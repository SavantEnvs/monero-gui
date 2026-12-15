// The hashes.txt path of Updater::verifySignature (src/qt/updater.cpp): a clearsigned message is
// parsed with openpgp::message_armored + signature_rsa::from_armored, then verified against every
// key of the maintainer's public key block.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>

#include "openpgp.h"
#include "maintainer_key.h"

static const openpgp::public_key_block *g_keys;

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  openpgp::initialize();
  // Read-only after this point: the key block is the fixed trust root, like Updater's.
  g_keys = new openpgp::public_key_block(std::string(kMaintainerKey));
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const std::string input(reinterpret_cast<const char *>(data), size);
  try {
    const openpgp::message_armored message(input);
    const openpgp::signature_rsa signature = openpgp::signature_rsa::from_armored(input);
    for (const auto &key : *g_keys) {
      (void)signature.verify(message, key);
    }
  } catch (const std::exception &) {
  }
  return 0;
}
