// Public key blocks (Updater loads the maintainer keys this way): the first byte picks the armored
// or the binary constructor of openpgp::public_key_block, the rest is the key data. Reaches the
// armor/base64 layer, public-key, subkey and user-id packets and the RSA MPI -> s-expression path.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>

#include "openpgp.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  openpgp::initialize();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  const bool armored = data[0] & 1;
  ++data;
  --size;
  try {
    if (armored) {
      const openpgp::public_key_block keys(std::string(reinterpret_cast<const char *>(data), size));
      (void)keys.user_id();
      for (const auto &key : keys) (void)key.bits();
    } else {
      const openpgp::public_key_block keys(epee::span<const uint8_t>(data, size));
      (void)keys.user_id();
      for (const auto &key : keys) (void)key.bits();
    }
  } catch (const std::exception &) {
  }
  return 0;
}
