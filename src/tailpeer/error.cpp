#include <tailpeer/error.hpp>

#include <utility>

namespace tailpeer {

TailpeerError make_error(ErrorOpcode opcode, std::string message, std::int32_t sys_errno) {
  return TailpeerError{opcode, sys_errno, std::move(message)};
}

} // namespace tailpeer
