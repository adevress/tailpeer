#pragma once

// Cooperative synchronization primitives for tailpeer fibers. All fibers live on
// one dojio::effio::FiberScheduler thread, so these primitives need no OS locks:
// they park the calling fiber with dojio::effio::SuspendEffect and are woken by
// another fiber on the same scheduler.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <utility>

#include <dojio/effect.hpp>
#include <tl/expected.hpp>

#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

/// One-shot/multi-waiter notification counter. notify() increments a generation
/// and wakes every parked waiter; wait() parks until the generation changes.
class FiberEvent {
public:
  FiberEvent() = default;
  FiberEvent(const FiberEvent&) = delete;
  FiberEvent& operator=(const FiberEvent&) = delete;

  [[nodiscard]] std::uint64_t generation() const noexcept { return generation_; }

  void notify() noexcept {
    generation_ += 1;
    auto waiters = std::move(waiters_);
    waiters_.clear();
    for (auto& waiter : waiters) {
      static_cast<void>(waiter.wake(false));
    }
  }

  /// Parks until generation changes from `seen`. Returns Cancelled if the fiber
  /// was woken by Switch cancellation.
  [[nodiscard]] Result<void> wait_since(std::uint64_t seen) {
    while (generation_ == seen) {
      Registration registration{this, seen};
      const bool cancelled = dojio::effio::perform(dojio::effio::SuspendEffect{&register_waiter, &registration});
      if (cancelled) {
        return tl::unexpected(make_error(ErrorOpcode::Cancelled, "fiber wait cancelled"));
      }
    }
    return {};
  }

private:
  struct Registration {
    FiberEvent* event;
    std::uint64_t seen;
  };

  static void register_waiter(void* self, dojio::effio::SuspendEffect::WaiterHandle waiter) {
    auto* registration = static_cast<Registration*>(self);
    if (registration->event->generation_ != registration->seen) {
      static_cast<void>(waiter.wake(false));
      return;
    }
    registration->event->waiters_.push_back(waiter);
  }

  std::uint64_t generation_ = 0;
  std::deque<dojio::effio::SuspendEffect::WaiterHandle> waiters_{};
};

/// Predicate wait on a FiberEvent. `pred` is evaluated after every wake.
template <typename Predicate> [[nodiscard]] Result<void> wait_until(FiberEvent& event, Predicate&& pred) {
  for (;;) {
    const std::uint64_t seen = event.generation();
    if (pred()) {
      return {};
    }
    if (auto waited = event.wait_since(seen); !waited) {
      return waited;
    }
  }
}

/// Single-scheduler blocking queue carried by value/shared handle. push() never
/// parks; pop() parks the calling fiber until an item is available or the channel
/// is closed. A non-zero capacity bounds the queue; pushes past the bound are
/// dropped and reported by returning false.
template <typename T> class FiberChannel {
public:
  explicit FiberChannel(std::pmr::memory_resource* resource = default_resource(), std::size_t capacity = 0)
      : queue_(resource), capacity_(capacity) {}
  FiberChannel(const FiberChannel&) = delete;
  FiberChannel& operator=(const FiberChannel&) = delete;

  bool push(T value) {
    if (closed_ || (capacity_ != 0U && queue_.size() >= capacity_)) {
      return false;
    }
    queue_.push_back(std::move(value));
    event_.notify();
    return true;
  }

  [[nodiscard]] std::size_t size() const noexcept { return queue_.size(); }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    event_.notify();
  }

  [[nodiscard]] bool closed() const noexcept { return closed_; }
  [[nodiscard]] bool empty() const noexcept { return queue_.empty(); }

  /// Non-blocking pop; empty optional if the queue is currently empty.
  [[nodiscard]] std::optional<T> try_pop() {
    if (queue_.empty()) {
      return std::nullopt;
    }
    T value = std::move(queue_.front());
    queue_.pop_front();
    return value;
  }

  /// Parks until an item is available. Returns Closed once closed and drained.
  [[nodiscard]] Result<T> pop() {
    for (;;) {
      if (!queue_.empty()) {
        T value = std::move(queue_.front());
        queue_.pop_front();
        return value;
      }
      if (closed_) {
        return tl::unexpected(make_error(ErrorOpcode::Closed, "channel closed"));
      }
      if (auto waited = wait_until(event_, [this] { return !queue_.empty() || closed_; }); !waited) {
        return tl::unexpected(waited.error());
      }
    }
  }

private:
  PmrDeque<T> queue_{};
  std::size_t capacity_ = 0;
  bool closed_ = false;
  FiberEvent event_{};
};

} // namespace tailpeer::detail
