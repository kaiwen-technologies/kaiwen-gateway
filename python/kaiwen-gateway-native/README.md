# `kaiwen-gateway-native` (Experimental Optional Companion)

Optional Rust/PyO3 `cp311-abi3` native companion distribution exposing the private
`_kaiwen_gateway_native` module for stateless `kaiwen_gateway.core` validators (`GW2.3`).

## Supported Experimental Targets (GW2.3 Scope)

- **Linux `manylinux_2_28` `x86_64`** (CPython 3.11, 3.12, 3.13 — single `cp311-abi3` wheel)
- **Linux `manylinux_2_28` `aarch64`** (CPython 3.11, 3.12, 3.13 — single `cp311-abi3` wheel)
- **Windows `win_amd64` (`x86_64`)** (CPython 3.11, 3.12, 3.13 — single `cp311-abi3` wheel)

### Explicitly Deferred Targets (NOT Native-Supported in GW2.3)

- `macos-arm64` (deferred due to unavailable GitHub Actions runner capacity; manual experimental
  workflow available in `.github/workflows/native-ci-macos-experimental.yml`)
- `macos-x86_64` and `windows-arm64` (deferred)

Untested/deferred platforms are **not** native-supported. The pure-Python `kaiwen-gateway`
package remains the default backend on all platforms (`dependencies = []`, zero Rust/Maturin
requirement). Explicit `backend="native"` selection fails closed (`NativeBackendUnavailableError`)
when `kaiwen-gateway-native` is not installed; there is no `auto` mode or silent fallback.

## Offline Wheelhouse Installation (Current Pre-Publication Procedure)

Packages are **not** published to PyPI in GW2.3, and the root `kaiwen-gateway[native]` extra is
deferred until a publication and dependency-resolution policy is approved. Install from a local
wheelhouse containing both wheels:

```bash
uv build --wheel --out-dir wheelhouse
(cd python/kaiwen-gateway-native && uvx maturin==1.17.0 build --release --locked --out ../../wheelhouse)
uv pip install --no-index --find-links wheelhouse kaiwen-gateway==0.1.0b2 kaiwen-gateway-native==0.1.0b2
```
