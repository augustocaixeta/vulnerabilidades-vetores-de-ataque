# Prova 02. Análise de Vulnerabilidades e Simulação de Vetores de Ataque

**Disciplina:** Segurança da Informação, 2º Semestre de 2026
**Instituição:** IFTM, Instituto Federal do Triângulo Mineiro
**Aluno:** Augusto Caixeta
**Professor:** Júnio Moreira (`junio-moreira`)
**Data:** Outubro de 2026

> [!WARNING]
> **Ambiente de laboratório controlado e isolado.** Todas as atividades descritas neste relatório foram **simuladas em máquinas virtuais** do autor, conectadas a uma Rede Interna do VirtualBox sem qualquer ligação com a internet ou com redes de produção. As máquinas alvo são sistemas **intencionalmente vulneráveis**, de propriedade do autor, utilizados exclusivamente para fins acadêmicos e didáticos. Nenhuma técnica foi, em momento algum, aplicada contra sistemas de terceiros. O objetivo é estritamente educacional: compreender vulnerabilidades conhecidas para saber defender-se delas.

## Sumário

1. Introdução e Objetivos
2. Fundamentação Teórica
3. Ambiente de Laboratório
4. Cenário 1. Comprometimento de Infraestrutura Linux (Metasploitable)
5. Cenário 2. Comprometimento de Estação de Trabalho (Windows)
6. Contramedidas e Mitigações
7. Conclusão
8. Vídeo Demonstrativo
9. Referências

## 1. Introdução e Objetivos

Este relatório documenta a execução de um teste de intrusão **controlado e simulado** contra dois alvos hospedados em máquinas virtuais, dentro de um laboratório isolado e sem acesso externo. O trabalho percorreu o ciclo completo de uma auditoria ofensiva, passando pelas fases de reconhecimento, varredura, enumeração, exploração e pós-exploração, sempre sobre alvos de propriedade do próprio autor.

Os objetivos definidos para a atividade foram mapear os serviços expostos em um alvo Linux (Metasploitable) e em um alvo Windows, identificar vulnerabilidades críticas documentadas com referência a CVE, demonstrar de forma controlada os vetores de intrusão até a obtenção de sessões de shell interativas, comprovar o nível de privilégio obtido por meio de comandos de pós-exploração e, sobretudo, propor contramedidas para cada falha estudada.

## 2. Fundamentação Teórica

### 2.1 Análise de Vulnerabilidades

A análise de vulnerabilidades é o processo sistemático de identificar, classificar e priorizar falhas de segurança em sistemas e serviços. Diferencia-se do teste de intrusão por concentrar-se na descoberta e avaliação das falhas, sem necessariamente explorá-las. O teste de intrusão avança sobre essa etapa ao demonstrar o impacto real de cada falha por meio de sua exploração controlada, em ambiente autorizado.

### 2.2 CVE e CVSS

O CVE (Common Vulnerabilities and Exposures) é um identificador único e público atribuído a uma vulnerabilidade conhecida, como por exemplo o CVE-2011-2523. O catálogo é mantido pela corporação MITRE e serve de referência comum entre pesquisadores, fornecedores e ferramentas.

O CVSS (Common Vulnerability Scoring System) é o sistema de pontuação que mede a severidade de uma vulnerabilidade em uma escala de 0 a 10. Falhas com nota igual ou superior a 9,0 são classificadas como críticas, indicando alto potencial de impacto e facilidade de exploração.

### 2.3 Fases de um Teste de Intrusão

O trabalho seguiu as cinco fases clássicas de um teste de intrusão. Na fase de reconhecimento ocorre a coleta inicial de informações sobre o alvo. A varredura realiza o mapeamento de hosts, portas e serviços ativos. A enumeração aprofunda a coleta, extraindo versões de serviços, usuários e compartilhamentos. A exploração utiliza uma vulnerabilidade identificada para obter acesso ao sistema. A pós-exploração comprova o controle obtido, avalia o privilégio alcançado e coleta as evidências do comprometimento.

### 2.4 Ferramentas Utilizadas

| Ferramenta | Função |
|-----------|--------|
| Kali Linux | Distribuição voltada à auditoria de segurança ofensiva |
| Nmap | Scanner de rede, portas e versões de serviço |
| Metasploit Framework | Plataforma de desenvolvimento e execução de exploits |
| Metasploitable 2 | Alvo Linux intencionalmente vulnerável |

## 3. Ambiente de Laboratório

### 3.1 Topologia

As máquinas foram conectadas a uma Rede Interna do VirtualBox nomeada `labsec`, sem acesso à internet, dentro da faixa de endereçamento 192.168.10.0/24. Todo o laboratório é virtual e roda sobre um único host físico do autor.

```
        Rede Interna "labsec" (192.168.10.0/24) — isolada, sem internet

   Kali (Atacante) ------> Metasploitable (Alvo Linux)        Windows (Alvo)
   192.168.10.20           192.168.10.10                      192.168.10.30
```

### 3.2 Máquinas Virtuais

| VM | Papel | Sistema Operacional | IP | Recursos |
|----|-------|---------------------|----|----------|
| Kali Linux | Estação de auditoria | Kali Rolling | 192.168.10.20 | 4 GB RAM, 2 CPU |
| Metasploitable | Alvo Linux | Ubuntu 8.04 (Linux 2.6) | 192.168.10.10 | 1 GB RAM, 1 CPU |
| Windows | Alvo Workstation | Windows 11 24H2 | 192.168.10.30 | 4 GB RAM, 2 CPU |

### 3.3 Configuração da Rede Isolada

Cada máquina foi configurada com o Adaptador 1 conectado à Rede Interna `labsec`. Como a Rede Interna do VirtualBox não disponibiliza servidor DHCP, os endereços foram atribuídos manualmente nas duas pontas. Os comandos de configuração estão reunidos no script [`scripts/setup-rede-lab.sh`](scripts/setup-rede-lab.sh).

No Metasploitable o endereço foi definido com o comando abaixo.

```bash
sudo ifconfig eth0 192.168.10.10 netmask 255.255.255.0 up
```

No Kali o endereço foi atribuído com os comandos a seguir.

```bash
sudo ip addr add 192.168.10.20/24 dev eth0
sudo ip link set eth0 up
```

A conectividade entre atacante e alvo foi validada a partir do Kali com um teste de ping, que retornou os três pacotes transmitidos sem perda, confirmando o isolamento e a comunicação dentro da rede virtual.

```bash
ping -c 3 192.168.10.10
```

Evidência: `evidencias/cenario1/01-ping-conectividade.png`
