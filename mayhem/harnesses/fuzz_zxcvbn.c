// Password-strength estimator, called the way WalletManager::getPasswordStrength does
// (src/libwalletqt/WalletManager.cpp): ZxcvbnMatch(password, user dict, &info), then free the info.
// Reaches the dictionary trie walk with l33t substitution (DictWork_t.PossChars, upstream fix
// c844e3d179), the user-dict, spatial, repeat, sequence and date matchers.
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "zxcvbn.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // The password is a C string; cost grows steeply with length, and the GUI's password fields are
  // short, so cap it at 256 bytes.
  if (size > 256) return -1;
  char *pw = (char *)malloc(size + 1);
  if (!pw) return 0;
  memcpy(pw, data, size);
  pw[size] = '\0';
  static const char *user_dict[] = {"monero", "fluffypony", NULL};
  ZxcMatch_t *info = NULL;
  (void)ZxcvbnMatch(pw, user_dict, &info);
  ZxcvbnFreeInfo(info);
  free(pw);
  return 0;
}
