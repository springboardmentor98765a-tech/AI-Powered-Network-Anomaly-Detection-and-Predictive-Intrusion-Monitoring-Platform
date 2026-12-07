from time import perf_counter

from .monitoring import (
    get_monitoring_summary,
    get_monitoring_flows,
    get_monitoring_timeline
)

from .alerts import get_alert_summary

from .analysis import get_analysis_summary


def benchmark(name, function):

    start = perf_counter()

    function()

    elapsed = perf_counter() - start

    print(f"{name}: {elapsed:.4f} seconds")


if __name__ == "__main__":

    print("=" * 60)
    print("NETSHIELD AI - PERFORMANCE BENCHMARK")
    print("=" * 60)

    benchmark(
        "Initial dataset load and summary",
        get_monitoring_summary
    )

    benchmark(
        "Cached monitoring summary",
        get_monitoring_summary
    )

    benchmark(
        "Traffic records - Page 1",
        lambda: get_monitoring_flows(
            page=1,
            page_size=25
        )
    )

    benchmark(
        "Traffic records - Page 2",
        lambda: get_monitoring_flows(
            page=2,
            page_size=25
        )
    )

    benchmark(
        "Attack traffic filtering",
        lambda: get_monitoring_flows(
            traffic_type="attack"
        )
    )

    benchmark(
        "Hourly traffic timeline",
        get_monitoring_timeline
    )

    benchmark(
        "Alert summary",
        get_alert_summary
    )

    benchmark(
        "Analysis summary",
        get_analysis_summary
    )

    print("=" * 60)
    print("BENCHMARK COMPLETED")
    print("=" * 60)