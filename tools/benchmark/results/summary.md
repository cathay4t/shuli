# Benchmark summary

- Runs per pair: 3
- Idle window: 6.0 s
- Traffic window: 10 s per direction
- AP node: dev (192.168.122.2), mt7921u, kernel 7.3.6-arch1-1
- STA node: fed (192.168.122.50), mt7921u, kernel 7.3.6-100.fc43.x86_64

## Daemon process usage

| Daemon | Role | Idle CPU (% core) | Traffic CPU (% core) | Median RSS (MiB) | Peak sampled RSS (MiB) | Threads |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| hostapd | AP | 0.0000 | 0.0002 | 10.20 | 10.20 | 1 |
| shuli-apd | AP | 0.0000 | 0.0000 | 7.50 | 7.50 | 17 |
| wpa_supplicant | STA | 0.0012 | 0.0004 | 10.90 | 10.90 | 1 |
| shulid | STA | 0.0000 | 0.0000 | 10.22 | 10.22 | 17 |

## TCP throughput

| Pair | AP to STA (Mbit/s) | STA to AP (Mbit/s) |
| --- | ---: | ---: |
| hostapd+wpa_supplicant | 29.26 | 35.51 |
| hostapd+shulid | 26.63 | 36.42 |
| shuli-apd+wpa_supplicant | 32.82 | 38.19 |
| shuli-apd+shulid | 32.30 | 37.90 |

CPU is process user+system time divided by the elapsed window.  RSS is read from `/proc/<pid>/status`.  TCP throughput is the receiver summary reported by iperf3 with the first second omitted.  The WiFi data path is in the kernel; userspace daemon CPU is expected to stay low in both stacks.
