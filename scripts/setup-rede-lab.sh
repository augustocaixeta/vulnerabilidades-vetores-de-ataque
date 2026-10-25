#!/usr/bin/env bash
#
# setup-rede-lab.sh
# Configuracao da rede interna isolada "labsec" (192.168.10.0/24) do VirtualBox.
#
# Ambiente de laboratorio academico, sem acesso a internet nem a redes de
# producao. A Rede Interna do VirtualBox nao fornece DHCP, portanto os
# enderecos sao atribuidos manualmente em cada maquina.
#
# Uso:
#   Execute no alvo Linux (Metasploitable) OU na estacao Kali, conforme o papel.
#
set -euo pipefail

PAPEL="${1:-}"

case "$PAPEL" in
  metasploitable)
    # Alvo Linux (Metasploitable 2)
    sudo ifconfig eth0 192.168.10.10 netmask 255.255.255.0 up
    ;;
  kali)
    # Estacao de auditoria (Kali Linux)
    sudo ip addr add 192.168.10.20/24 dev eth0
    sudo ip link set eth0 up
    ;;
  *)
    echo "Uso: $0 {metasploitable|kali}" >&2
    exit 1
    ;;
esac

echo "Endereco configurado para o papel: $PAPEL"
echo "Validacao de conectividade (a partir do Kali):"
echo "  ping -c 3 192.168.10.10"
