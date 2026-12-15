// QR images scanned from the camera or captured from the screen (QrScanThread /
// QrCodeScanner): QrDecoder::decode(const QImage &) copies a grayscale frame into quirc and runs
// identify / extract / decode. The first two input bytes give the frame's width and height
// (1..256), the rest is its 8-bit grayscale pixels, row by row, zero-padded when short.
#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <cstring>
#include <exception>

#include <QImage>

#include "Decoder.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return 0;
  const int width = data[0] + 1;
  const int height = data[1] + 1;
  data += 2;
  size -= 2;
  QImage image(width, height, QImage::Format_Grayscale8);
  if (image.isNull()) return 0;
  for (int y = 0; y < height; ++y) {
    uchar *line = image.scanLine(y);
    std::memset(line, 0, width);
    const size_t off = static_cast<size_t>(y) * width;
    if (off < size) std::memcpy(line, data + off, std::min<size_t>(width, size - off));
  }
  try {
    QrDecoder decoder;
    (void)decoder.decode(image);
  } catch (const std::exception &) {
  }
  return 0;
}
