# MISRA C++:2023 deviations

| ID | Rule | Justification |
| --- | --- | --- |
| DEV-001 | 6.0.1 / 6.2.1 | `dojio` and POSIX C ABI types are isolated at syscall boundaries in `.cpp` files. |
| DEV-002 | 16.0.1 | `#pragma once` is used instead of include guards, matching Dojio. |
| DEV-003 | 8.2.1 | `reinterpret_cast` is confined to byte-buffer adapters in `.cpp` files. |
| DEV-004 | 7.0.2 | `std::uint8_t` byte buffers are used for wire formats; `std::byte` is used for I/O buffers. |
