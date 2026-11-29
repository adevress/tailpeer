#include <nanobench.h>

#include <tailpeer/addr.hpp>

int main() {
  tailpeer::ConnInfo info;
  info.server_public = tailpeer::NodePublic{};
  info.region_id = 1;
  const auto addr = info.to_addr();
  ankerl::nanobench::Bench bench;
  bench.title("tailpeer address encoding").unit("encode").epochs(100);
  bench.run("ConnInfo::to_addr", [&]() { ankerl::nanobench::doNotOptimizeAway(info.to_addr()); });
  bench.run("Addr::parse", [&]() { ankerl::nanobench::doNotOptimizeAway(tailpeer::Addr{addr}.parse()); });
  return 0;
}
