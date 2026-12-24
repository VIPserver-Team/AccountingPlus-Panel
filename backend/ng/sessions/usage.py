"""64-bit RADIUS counters and monotonic billed usage."""


def total_bytes(octets: int, gigawords: int) -> int:
    if not isinstance(octets, int) or not isinstance(gigawords, int):
        raise ValueError("counter_type")
    if octets < 0 or octets > 0xFFFFFFFF or gigawords < 0:
        raise ValueError("counter_range")
    return (gigawords << 32) + octets


def apply_counter(billed: int, generation_value: int, generation: int,
                  new_value: int, event_at, last_event_at, *, allow_reset: bool = True,
                  legacy_counter: bool = False):
    """Return billed, generation value, generation, and whether the sample was applied.

    An older sample never reduces the last known total. A newer sample that goes
    backwards starts a new counter generation and adds that generation's bytes.
    """
    if last_event_at is not None and event_at < last_event_at:
        return billed, generation_value, generation, False
    if new_value >= generation_value:
        return billed + (new_value - generation_value), new_value, generation, True
    if not allow_reset or event_at == last_event_at:
        return billed, generation_value, generation, False
    # A legacy 32-bit sample can wrap without sending Gigawords. Only infer
    # rollover for a transition across the boundary between ordered samples.
    wrap = 1 << 32
    window = 1 << 24
    if legacy_counter and wrap - window <= generation_value < wrap and new_value < window:
        return billed + wrap - generation_value + new_value, new_value, generation, True
    return billed + new_value, new_value, generation + 1, True
