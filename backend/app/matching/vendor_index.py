"""In-memory lookup over the product lists of vendor advisories (CSAF, HMS), built once per scan."""
from collections import Counter, defaultdict

from . import cpe
from .normalize import key, order_matches


class VendorIndex:
    def __init__(self, advisories):
        self.cpe, self.model, self.names = defaultdict(set), defaultdict(set), []
        self.patterns = []
        for a in advisories:
            for p in a.products:
                if p["c"]:
                    self.cpe[p["c"]].add(a.pk)
                if "*" in p["m"] or "?" in p["m"]:
                    self.patterns.append((p["m"], p["c"], a.pk, a.id))
                elif p["m"]:
                    self.model[p["m"]].add((p["c"], a.pk, a.id))
                if p["n"]:
                    self.names.append((p["n"], a.pk))

    def by_model(self, model):
        """[(cpe base, advisory pk, advisory id)] for an order number."""
        k = key(model)
        if not k:
            return []
        hits = list(self.model.get(k, ())) + list(self.model.get("0" + k, ()))
        return hits + [(c, pk, i) for p, c, pk, i in self.patterns if order_matches(k, p)]

    def match(self, comp):
        """{advisory pk: matched_by} for a component.
        ponytail: CSAF version ranges are not evaluated yet; every hit goes to triage (see misc/consigli.md #2)."""
        out = {}
        if comp.cpe:
            out.update({a: "cpe" for a in self.cpe.get(cpe.base(comp.cpe), ())})
        for _, pk, _ in self.by_model(comp.model):
            out.setdefault(pk, "model")
        n = key(comp.name)
        if not comp.cpe and not comp.model and len(n) >= 6:
            # ponytail: name substring, noisy for generic names; only used when no cpe/model is known
            out.update({a: "name" for pn, a in self.names if n in pn and a not in out})
        return out

    def cpe_candidates(self, model):
        """CPE bases the vendor advisories associate with an order number, most frequent first."""
        hits = self.by_model(model)
        advs = defaultdict(set)
        for c, _, i in hits:
            advs[c].add(i)
        count = Counter(c for c, _, _ in hits if c)
        return [{"cpe": c, "source": "csaf", "info": "advisory: " + ", ".join(sorted(advs[c])[:5])}
                for c, _ in count.most_common(5)]
