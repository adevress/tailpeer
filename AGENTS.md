# Tailpeer engineering notes

- Follow the Dojio C++20/MISRA style in `misc/CODE_GUIDELINES.md`.
- Public headers live under `include/tailpeer/`; implementation details stay in `src/tailpeer/`.
- Use `tl::expected` / `tailpeer::Result<T>` for fallible operations.
- Never block the `dojio::RingEngine` thread; use `dojio` operations and timers.
- Keep protocol codecs byte-exact with `base/tailcat/` and add a regression test for every wire change.
