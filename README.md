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

## 4. Cenário 1. Comprometimento de Infraestrutura Linux (Metasploitable)

> Alvo de laboratório intencionalmente vulnerável (Metasploitable 2), de propriedade do autor, executado em máquina virtual isolada.

### 4.1 Reconhecimento e Varredura

A varredura de portas, versões de serviço e detecção de sistema operacional foi conduzida a partir do Kali com o Nmap. A opção `-sV` solicita a identificação da versão de cada serviço, a opção `-O` realiza a detecção do sistema operacional do alvo e a opção `-n` desativa a resolução de nomes, adequada ao ambiente isolado sem DNS.

```bash
sudo nmap -sV -O -n 192.168.10.10
```

Evidência: `evidencias/cenario1/02-nmap-scan.png`

A varredura retornou vinte e três portas abertas, a maioria executando versões antigas de serviços. O sistema operacional foi identificado como Linux com kernel da série 2.6. Os serviços de maior relevância para a análise estão consolidados na tabela a seguir.

| Porta | Serviço | Versão | Observação |
|-------|---------|--------|-----------|
| 21 | ftp | vsftpd 2.3.4 | Versão associada a backdoor documentado |
| 22 | ssh | OpenSSH 4.7p1 | Versão desatualizada |
| 23 | telnet | Linux telnetd | Protocolo em texto claro |
| 139 e 445 | netbios e smb | Samba 3.x | Associado ao CVE-2007-2447 |
| 6667 | irc | UnrealIRCd | Associado ao CVE-2010-2075 |
| 3306 | mysql | MySQL 5.0.51a | Banco de dados exposto |

### 4.2 Vulnerabilidade Selecionada

A partir dos resultados da enumeração, foi selecionado o serviço vsftpd 2.3.4 na porta 21 como vetor de estudo.

| Campo | Valor |
|-------|-------|
| Serviço | vsftpd 2.3.4 na porta 21/TCP |
| CVE | CVE-2011-2523 |
| CVSS | 10.0, classificada como crítica |
| Tipo | Backdoor com execução remota de código |

Em 2011 o pacote oficial de distribuição do vsftpd 2.3.4 teve seu código fonte comprometido com a inserção de um backdoor. O caso é reconhecido como um exemplo histórico de ataque à cadeia de suprimentos, no qual o comprometimento ocorre na origem do software distribuído aos usuários. É justamente por isso que a versão foi escolhida para o estudo: ela ilustra o risco de software de origem não verificada.

### 4.3 Demonstração da Falha

A demonstração foi conduzida de forma controlada a partir do Kali, acionando o backdoor conhecido presente nessa versão específica e adulterada do vsftpd 2.3.4. O procedimento, amplamente documentado no guia público do Metasploitable 2, evidencia o impacto da falha sem camadas de automação intermediárias.

Estabelecida a conexão com o serviço FTP na porta 21, o servidor respondeu com a saudação `220 (vsFTPd 2.3.4)`, confirmando a versão vulnerável. O envio de credenciais que acionam o gatilho do backdoor faz o serviço passar a escutar em uma porta secundária, à qual se conecta em seguida.

Evidência: `evidencias/cenario1/03-exploit-sessao-root.png`

A conexão abriu um shell interativo no sistema alvo, sem solicitação de autenticação, caracterizando o comprometimento total daquela máquina virtual de laboratório.

### 4.4 Pós-exploração

Com o shell estabelecido, foram executados comandos de leitura para comprovar o controle do sistema e o nível de privilégio obtido.

```bash
id
whoami
hostname
ifconfig
```

As saídas obtidas foram as seguintes.

```
id
uid=0(root) gid=0(root)
whoami
root
hostname
metasploitable
ifconfig
eth0      Link encap:Ethernet  HWaddr 08:00:27:88:53:2c
          inet addr:192.168.10.10  Bcast:192.168.10.255  Mask:255.255.255.0
          inet6 addr: fe80::a00:27ff:fe88:532c/64 Scope:Link
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1
```

Evidência: `evidencias/cenario1/04-pos-exploracao.png`

O comando `id` retornou UID igual a zero, o que comprova o comprometimento total do alvo, uma vez que o acesso foi obtido já no nível máximo de privilégio do sistema. O comando `hostname` retornou `metasploitable` e o `ifconfig` apresentou o endereço `192.168.10.10` na interface `eth0`, confirmando que o shell estava em execução dentro da máquina virtual alvo e não na estação atacante.
