from argus_python.exporter import CircuitBreaker


def test_circuit_breaker_opens_after_50_consecutive_failures():
    now = [1000.0]
    cb = CircuitBreaker(failure_threshold=50, cooldown_seconds=60.0, clock=lambda: now[0])

    assert cb.allow_request() is True
    for _ in range(49):
        cb.record_failure()
        assert cb.in_bypass_mode is False
        assert cb.allow_request() is True

    cb.record_failure()
    assert cb.in_bypass_mode is True
    assert cb.allow_request() is False

    # Still blocked at +59s
    now[0] += 59.0
    assert cb.allow_request() is False

    # Probing allowed at +60s
    now[0] += 1.0
    assert cb.allow_request() is True

    # Success closes circuit
    cb.record_success()
    assert cb.in_bypass_mode is False


def test_circuit_breaker_rearms_cooldown_if_half_open_probe_fails():
    now = [100.0]
    cb = CircuitBreaker(failure_threshold=2, cooldown_seconds=30.0, clock=lambda: now[0])

    assert cb.state == "CLOSED"
    cb.record_failure()
    cb.record_failure()
    assert cb.state == "OPEN"
    assert cb.allow_request() is False

    now[0] += 30.0
    assert cb.state == "HALF_OPEN"
    assert cb.allow_request() is True

    # Probe fails -> must re-arm cooldown for another 30 seconds
    cb.record_failure()
    assert cb.state == "OPEN"
    assert cb.allow_request() is False
    now[0] += 29.0
    assert cb.allow_request() is False
    now[0] += 1.0
    assert cb.allow_request() is True
    cb.record_success()
    assert cb.state == "CLOSED"
