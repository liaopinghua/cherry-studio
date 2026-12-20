import { MIMEType } from 'node:util'

import { decodeBuffer, getEncoding } from 'encoding-sniffer'
import iconv from 'iconv-lite'

const HTML_PRESCAN_BYTES = 1024

/** Limit in-document encoding declarations to the formats that define them. */
function sniffLength(body: Buffer, mime?: MIMEType): number {
  if (mime?.essence === 'text/html') return HTML_PRESCAN_BYTES
  if (!mime || mime.subtype === 'xml' || mime.subtype.endsWith('+xml')) {
    const prefix = body.subarray(0, 1024)
    if (prefix.subarray(0, 5).toString('latin1') === '<?xml') {
      const end = prefix.indexOf('?>')
      if (end !== -1) return end + 2
    }
    return 6 // BOM or a UTF-16 XML prefix
  }
  return 3 // BOM only: markup-looking text can be literal content
}

// HTML parses a leading `<?xml …?>` as a bogus comment, so it declares no encoding.
// Masking the `?` keeps the sniffer on that path without moving any byte offset.
function htmlPrescanBytes(body: Buffer): Buffer {
  const prefix = body.subarray(0, HTML_PRESCAN_BYTES)
  if (prefix.subarray(0, 5).toString('latin1') !== '<?xml') return prefix
  const masked = Buffer.from(prefix)
  masked[1] = 0x21 // '!'
  return masked
}

export function decodeRemoteText(body: Buffer, contentType?: string): string {
  let mime: MIMEType | undefined
  if (contentType) {
    try {
      mime = new MIMEType(contentType)
    } catch {
      // A malformed Content-Type provides no usable charset.
    }
  }
  if (mime?.subtype === 'json' || mime?.subtype.endsWith('+json')) return new TextDecoder().decode(body)
  const options = {
    transportLayerEncodingLabel: mime?.params.get('charset') ?? undefined,
    defaultEncoding: 'UTF-8',
    maxBytes: sniffLength(body, mime)
  }
  // The sniffer reads a leading XML declaration, so HTML must be sniffed apart from what it decodes.
  if (mime?.essence === 'text/html') return iconv.decode(body, getEncoding(htmlPrescanBytes(body), options))
  return decodeBuffer(body, options)
}
