"""Probes: each one reads one area of the target through a Transport and returns facts.

Probes only read. They never run anything outside the transport's read-only list.
`base` defines what a probe is; `registry` lists the probes a scan runs, in order.
"""
