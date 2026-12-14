// Product photo cutout: the white background connected to the image border becomes transparent (PNG).
// Flood fill from the edges, so white parts inside the device are kept; edge pixels get partial alpha
// with the white "un-mixed" out of their colour, to avoid a light halo on the dark theme.
// ponytail: plain threshold flood fill, good for catalog shots on white; a real matting model if photos get busier
const HARD = 24  // distance from white still counted as background (JPEG noise)
const SOFT = 90  // up to here, pixels touching the background become semi-transparent

export async function cutoutWhite(file) {
  const bmp = await createImageBitmap(file)
  const { width: w, height: h } = bmp
  const cv = new OffscreenCanvas(w, h)
  const ctx = cv.getContext('2d')
  ctx.drawImage(bmp, 0, 0)
  const img = ctx.getImageData(0, 0, w, h)
  const px = img.data
  const dist = (i) => 255 - Math.min(px[i * 4], px[i * 4 + 1], px[i * 4 + 2])  // 0 = pure white
  const bg = new Uint8Array(w * h)
  const stack = []
  const seed = (i) => { if (!bg[i] && px[i * 4 + 3] && dist(i) <= HARD) { bg[i] = 1; stack.push(i) } }
  for (let x = 0; x < w; x++) { seed(x); seed((h - 1) * w + x) }
  for (let y = 0; y < h; y++) { seed(y * w); seed(y * w + w - 1) }
  let removed = 0
  while (stack.length) {
    const i = stack.pop(), x = i % w
    removed++
    if (x > 0) seed(i - 1)
    if (x < w - 1) seed(i + 1)
    if (i >= w) seed(i - w)
    if (i < w * (h - 1)) seed(i + w)
  }
  if (removed < w * h * 0.02) return file  // no white background: keep the photo as it is

  for (let i = 0; i < w * h; i++) {
    if (bg[i]) { px[i * 4 + 3] = 0; continue }
    const x = i % w
    const edge = (x > 0 && bg[i - 1]) || (x < w - 1 && bg[i + 1]) || (i >= w && bg[i - w]) || (i < w * (h - 1) && bg[i + w])
    const d = dist(i)
    if (!edge || d >= SOFT) continue
    const a = (d - HARD) / (SOFT - HARD)
    for (let c = 0; c < 3; c++) px[i * 4 + c] = Math.max(0, Math.round((px[i * 4 + c] - 255 * (1 - a)) / a))
    px[i * 4 + 3] = Math.round(px[i * 4 + 3] * a)
  }
  ctx.putImageData(img, 0, 0)
  const blob = await cv.convertToBlob({ type: 'image/png' })
  return new File([blob], (file.name || 'foto').replace(/\.\w+$/, '') + '.png', { type: 'image/png' })
}
