"""English -> Italian translation of the vendors' remedies, by a small neural model inside the app: OPUS-MT en-it
(University of Helsinki), converted to CTranslate2 int8 by the Dockerfile. CPU only, nothing leaves the machine.
A translation is only a reading aid: a sentence whose versions, codes or links do not come out identical, or that
comes out broken, stays in English."""
import re
import threading
from collections import Counter
from pathlib import Path

from ..config.settings import TRANSLATE_DIR

_lock, _model = threading.Lock(), None
MIN_SCORE = -0.7  # average log-probability per token: below it the model is guessing
URL = re.compile(r"(<?https?://\S+)")
SENTENCE = re.compile(r"(?<=[.!?;])\s+(?=[A-Z])")
EXACT = re.compile(r"\S+@\S+|\S*\d\S*")  # must be found again as it is: addresses, anything with a digit
ACRONYM = re.compile(r"\b[A-Z][A-Z0-9]+\b")
GERMAN = re.compile(r"\b(?:und|oder|nicht|werden|eine[rnms]?|der|das|auf|bitte)\b", re.I)
# the vendors' set phrases (half of the corpus): a rule is exact, the model sometimes drops a digit of the version
PHRASES = [(re.compile(a + r"\.?", re.I), b) for a, b in (
    (r"(?:update|upgrade) to (?:version )?(V?\d[\w.]*(?: (?:SP|Upd|Update|HF|Patch) ?\d+)*) or (?:later|higher|newer)(?: versions?)?", r"Aggiornare alla versione \1 o successiva"),
    (r"(?:update|upgrade) to (?:version )?(V?\d[\w.]*(?: (?:SP|Upd|Update|HF|Patch) ?\d+)*)", r"Aggiornare alla versione \1"),
    (r"(?:currently )?no (?:fix|remediation) is (?:currently )?planned", "Al momento non è prevista una correzione"),
    (r"(?:currently )?no (?:fix|remediation) is (?:currently )?available", "Al momento non è disponibile una correzione"))]
# words the model gets wrong in this field: (before, after) the translation
BEFORE = [(re.compile(a), b) for a, b in ((r"[“”„]", '"'), (r"[‘’]", "'"), (r"[™®]", ""), (r"\b([Ff])ixed\b(?! (?:IP|address))", "corrected"),
                                                  (r"\b(address)(?:es|ed)?\b(?= (?:this|these|CVE))", "correct"), (r"\b[Aa]ir[- ]?gap(?:ped)?\b", "isolated"),
                                                  (r"\bdiscontinued\b", "withdrawn from sale"), (r"\s+", " "))]
AFTER = [(re.compile(a), b) for a, b in ((r"\battenuazion", "mitigazion"), (r"\bAttenuazion", "Mitigazion"), (r"\bcontrollor[ei]\b", "controller"),
                                                 (r"\bdel cerotto\b", "della patch"), (r"\bil cerotto\b", "la patch"), (r"\bcerott[oi]\b", "patch"))]
# a line of only names (product lists) is left alone, unless it starts with one of these orders
LINKING = {"for", "of", "and", "or", "with", "on", "the", "to", "in", "by", "from", "all", "x"}
ORDER = re.compile(r"(?:disable|enable|block|restrict|limit|use|update|upgrade|apply|avoid|install|contact|close|change|remove|replace|activate|deactivate|configure)\b", re.I)


def available():
    return bool(TRANSLATE_DIR) and (Path(TRANSLATE_DIR) / "model.bin").is_file()


def _load():
    global _model
    if _model is None:
        import ctranslate2
        import sentencepiece
        d = Path(TRANSLATE_DIR)
        _model = (ctranslate2.Translator(str(d), device="cpu", compute_type="int8", inter_threads=1, intra_threads=2),
                  sentencepiece.SentencePieceProcessor(str(d / "source.spm")), sentencepiece.SentencePieceProcessor(str(d / "target.spm")))
    return _model


def exact(t):
    return Counter(x.strip(".,;:()[]<>\"'*") for x in EXACT.findall(t))


def faithful(en, it):
    """The checks a machine can do on a translation: same versions and codes, acronyms and negation kept, no runaway or lost text."""
    neg = re.search(r"\b(?:not|never|cannot|no)\b|n't\b", en, re.I)
    names = {x for x in ACRONYM.findall(en)} - {"NOT", "NOTE", "WARNING", "AND", "OR", "US", "USA", "EU", "IMPORTANT", "ATTENTION"}
    return (exact(en) == exact(it) and names <= set(ACRONYM.findall(it)) and 0.6 < len(it) / len(en) < 1.9
            and (not neg or bool(re.search(r"\b(?:non|mai|nessun\w*|né|senza)\b|disattiv|disabilit|imposs", it, re.I))))


def wanted(x):
    """Is it an English sentence? Not codes, paths, table rows, product names, German."""
    if x.startswith("|") or " " not in x and "/" in x:
        return False
    words = re.findall(r"(?<![\w.])[A-Za-z]{2,}(?![\w])", x)
    return bool(words) and len(GERMAN.findall(x)) < 2 and bool(ORDER.match(x) or any(w.islower() and w not in LINKING for w in words))


def phrase(x):
    for rx, it in PHRASES:
        if m := rx.fullmatch(x):
            return m.expand(it) + ("." if x.endswith(".") else "")


def _run(sentences):
    """{sentence: Italian, or the sentence itself when the translation fails the checks}"""
    tr, src, tgt = _load()
    clean = []
    for x in sentences:
        for rx, new in BEFORE:
            x = rx.sub(new, x)
        clean.append(x)
    res = tr.translate_batch([src.encode(x, out_type=str)[:400] for x in clean], beam_size=4, max_batch_size=8,
                             max_decoding_length=400, return_scores=True)
    out = {}
    for x, en, r in zip(sentences, clean, res):
        it = tgt.decode(r.hypotheses[0]).strip()
        for rx, new in AFTER:
            it = rx.sub(new, it)
        out[x] = it if r.scores[0] > MIN_SCORE and faithful(en, it) else x
    return out


def _lines(t):
    """Lines, with those broken in the middle of a sentence joined again; bullets and blank lines stay."""
    out = []
    for line in t.splitlines():
        prev = out[-1] if out else ""
        if (prev.strip() and line.strip() and not URL.search(prev[-200:].split(" ")[-1]) and not re.match(r"\s*[-*•–·|]", line)
                and prev.rstrip()[-1] not in ".:;!?|" and (re.match(r"\s*[a-z]", line) or len(prev) > 60)):
            out[-1] = prev.rstrip() + " " + line.strip()
        else:
            out.append(line)
    return out


_done = {}  # ponytail: in memory, about 5000 distinct sentences exist; a table if the restart cost is ever felt


def to_italian(texts):
    """The texts in Italian. Links never reach the model; what is not surely right stays in English."""
    # text -> pieces: sentences at even positions, what is between them (bullets, spaces, links) at odd ones
    split = []
    for t in texts:
        parts = []
        for n, line in enumerate(_lines(t)):
            lead = re.match(r"[\s\-*•–·]*", line)[0]
            parts += [("", "\n" * bool(n) + lead)]
            for piece in URL.split(line[len(lead):].rstrip()):
                if URL.match(piece):
                    parts.append(("", piece))
                    continue
                for i, x in enumerate(SENTENCE.split(piece)):
                    a, b = re.match(r"\s*", x)[0], re.search(r"\s*$", x)[0]
                    parts += [("", " " * bool(i) + a), (x.strip(), "")] + ([("", b)] if x.strip() else [])
        split.append(parts)
    with _lock:  # one at a time: it is CPU work
        if len(_done) > 20000:
            _done.clear()
        for x in dict.fromkeys(x for p in split for x, _ in p if x and x not in _done):
            _done[x] = phrase(x) or (None if wanted(x) else x)
        if todo := [x for x, v in _done.items() if v is None]:
            try:
                _done.update(_run(todo))
            finally:
                for x in todo:
                    if _done[x] is None:  # the model failed: ask again next time
                        del _done[x]
        return ["".join(_done[x] if x else glue for x, glue in p) for p in split]
