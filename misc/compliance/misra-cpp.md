# MISRA C++:2023 compliance posture

Tailpeer targets MISRA C++:2023 with the same documented deviations as Dojio.
The build enables `-Wall -Wextra -Wpedantic -Werror=conversion -Wshadow
-Wformat-security -fwrapv`. Deviations are tracked in
`misc/compliance/misra-deviations.md` and reviewed with every protocol change.
