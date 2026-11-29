# Tailpeer code guidelines

Tailpeer inherits the Dojio C++20/MISRA C++:2023 style. The short version:

- `#pragma once` in every header; `//` comments and `///` API documentation.
- Public API in `namespace tailpeer`; internal headers in `tailpeer::detail`.
- Types and enum classes are `CamelCase`; functions and variables are `snake_case`.
- Private members end in `_`; compile-time constants start with `k_`.
- Use fixed-width integers (`std::uint32_t`, `std::int64_t`, ...) outside POSIX/ABI boundaries.
- Never use `using namespace`, C-style casts, or `reinterpret_cast` in public headers.
- Avoid pre/post increment outside `for` loop headers; use `x += 1`.
- Return `Result<T>` (`tl::expected<T, TailpeerError>`) for expected failures.
- Public headers must not include POSIX, Linux, OpenSSL or libsodium headers.
- Keep `dojio::RingEngine` single-threaded; all I/O is asynchronous.
