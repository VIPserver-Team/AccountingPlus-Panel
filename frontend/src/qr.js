// A QR code of the exact text, drawn in the browser (no server involved, nothing is sent anywhere). Returns an SVG string, or "" when the text is too long for a QR code.
import qrcode from "qrcode-generator"

export function qrSvg(text, cellSize = 4) {
  try {
    const code = qrcode(0, "M")
    code.addData(String(text), "Byte")
    code.make()
    return code.createSvgTag({ cellSize, margin: 4, scalable: true })
  } catch {
    return ""
  }
}
