// A detached binary OpenPGP signature (the hashes.txt.sig form): signature_rsa::from_buffer parses
// the packet stream and the v4 signature packet, then verify() hashes a fixed message and checks it
// against each maintainer key.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>

#include "openpgp.h"
#include "maintainer_key.h"

static const openpgp::public_key_block *g_keys;
static const char kMessage[] = "# This GPG-signed message exists to confirm the SHA256 sums of Monero binaries.\n";

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  openpgp::initialize();
  g_keys = new openpgp::public_key_block(std::string(kMaintainerKey));
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  try {
    const openpgp::signature_rsa signature = openpgp::signature_rsa::from_buffer({data, size});
    const epee::span<const uint8_t> message(reinterpret_cast<const uint8_t *>(kMessage), sizeof(kMessage) - 1);
    for (const auto &key : *g_keys) {
      (void)signature.verify(message, key);
    }
  } catch (const std::exception &) {
  }
  return 0;
}
