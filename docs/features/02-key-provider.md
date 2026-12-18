# F2. Pluggable key-provider hook

## What it does
Lets you supply your own seed-to-key algorithm so GariMoto can get past OEM
security access that the built-in weak checks cannot derive. This is the slot
for your own 0x27 work (Zero).

## Why
The built-in security-access worker only tries textbook-weak transforms. A sound
OEM algorithm is not weak, so nothing unlocks. That is the correct result for a
secure ECU. But when you hold the real key logic, you want GariMoto to use it and
test what sits behind the locked door.

## How it works
- A provider derives a key from a seed for a level, or returns None.

      class KeyProvider(Protocol):
          def derive_key(self, level: int, seed: bytes) -> bytes | None: ...

- Configure it in the run config, pointing at a module attribute or a file:

      "key_provider": "zero.keys:provider"
      "key_provider": "/Users/leon/zero/keys.py:derive"

  The target is a provider instance, a provider class (instantiated), or a plain
  callable `(level, seed) -> bytes | None`.
- The security-access worker tries the weak transforms first. If none unlock a
  level and a provider is configured, it requests a fresh seed and asks the
  provider for the key. A provider unlock is recorded as legitimate access, not
  a weakness.

## Security
Loading a provider imports and runs your code. Point it only at code you trust.
It is your own config, never loaded from a scanned target.

## Tested
`tests/test_key_provider.py` loads a provider for the sim's sound `oem2` level
(0x05) and confirms the weak checks do not unlock it but the provider does. It
also checks the loader for module, callable and file specs.
