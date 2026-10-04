#!/usr/bin/env python3
from bcc import BPF
from pathlib import Path

bpf_src = Path('ebpf-probe.c').read_text()
bpf = BPF(text=bpf_src).trace_print()