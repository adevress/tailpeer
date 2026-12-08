## Code style instructions
- Follow `misc/CODE_GUIDELINES.md`


## Dependency resolution

- Read @misc/PACKAGING_GUIDELINES.md for dependency resolution

## Test instructions
 - Run `ctest -V`

## Formatting instructions
- Run `task format`

## Dojio usage instructions
 - The rules in @misc/DOJIO_USAGE_GUIDELINE.md apply to the *entire* project, not only to
   consumers of the dojio library: every dojio callback, `BoxPtr`, `SharedValue`, `Channel`
   and `RingEngine` interaction in `include/`, `src/` and the demos must respect them
 - Rule #1 in particular: never capture `this` (nor any reference) in a dojio completion
   callback; capture a `dojio::SharedValue` self-handle by value instead
   (see the pattern in `src/tailpeer/magicsock.cpp`)


