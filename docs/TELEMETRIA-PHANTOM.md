# Simulação de telemetria nas CPEs Phantom

Em TR-069 → CPEs simulados, selecione **Configurar** na linha da CPE.
Escolha um cenário (normal, alto consumo, CPU/memória altas, sinal óptico
fraco/forte ou Wi-Fi fraco) ou configure os números de forma independente.
Selecione TR-098/TR-181 no modelo de dados e clique em **Aplicar**.

Exemplo de telemetria por CPE na API GET/PUT /api/lab/phantoms:

```json
{
  "download_mbps": 450,
  "upload_mbps": 120,
  "cpu_percent": 95,
  "memory_mib": 256,
  "memory_percent": 96,
  "optical_rx_dbm": -29.5,
  "optical_tx_dbm": 2.1,
  "wifi_dbm": -77
}
```

O objeto acima vai na propriedade `telemetry` de cada Phantom. Configurações
antigas sem essa propriedade usam o perfil Normal.

## Métricas enviadas ao ACS

Cada Inform inclui as métricas sintéticas. A mesma árvore responde a GPV/GPN.
Os valores são isolados por identidade de CPE, e nenhum tráfego real é gerado.

| Métrica | TR-098 | TR-181 |
|---|---|---|
| WAN download/upload | InternetGatewayDevice.WANDevice.1.WANCommonInterfaceConfig.TotalBytesReceived/Sent; contadores EthernetBytesReceived/Sent na Stats da WANPPPConnection ou WANIPConnection ativa | Device.IP.Interface.1.Stats.BytesReceived/Sent; também Device.PPP.Interface.N.Stats.BytesReceived/Sent para PPPoE |
| CPU | InternetGatewayDevice.DeviceInfo.ProcessStatus.CPUUsage | Device.DeviceInfo.ProcessStatus.CPUUsage |
| Memória | InternetGatewayDevice.DeviceInfo.MemoryStatus.Total/Free | Device.DeviceInfo.MemoryStatus.Total/Free |
| Óptico RX/TX | InternetGatewayDevice.WANDevice.1.X_LAB_OpticalInterfaceConfig.RXPower/TXPower | Device.Optical.Interface.1.OpticalSignalLevel/TransmitOpticalLevel |
| Wi-Fi | X_LAB_SignalStrength de cada AssociatedDevice | SignalStrength de cada AssociatedDevice |

- Os contadores de WAN são unsignedLong (64 bits, inclusive no TR-098, como
  extensão de laboratório já usada pelo LabRouter). Crescem pela taxa
  configurada e pelo tempo decorrido; zeram no reboot simulado ou restart do
  processo. Trocar a taxa preserva o total já acumulado. A mudança passa a valer
  na próxima leitura do perfil pelo agente.
- CPU é percentual; memória Total/Free é em KiB. Percentual usado é derivável.
- Óptico RX/TX são valores separados de potência, em milésimos de dBm no CWMP:
  -29500 corresponde a -29,5 dBm. Os caminhos X_LAB no TR-098 são específicos
  do simulador e não representam os parâmetros de um fabricante real.
  A diferença RX-TX da mesma ONU não é uma medida real de atenuação do enlace.
- O sinal configurado é a base do cliente Wi-Fi de 2,4 GHz; o cliente de 5 GHz
  fica 13 dB abaixo, limitado ao intervalo -100 até 0 dBm.
- Os gauges são fixos até que o operador mude o perfil, enquanto os contadores
  de tráfego mudam com o tempo. Não há consumo de banda, CPU ou memória
  correspondente no Linux, nem ligação a uma fibra física.
- Para comparar taxas no ACS, capture pelo menos dois Informs, divida o delta
  dos contadores pela diferença real de tempo e multiplique por 8.

## Verificação

```sh
go test -race ./internal/cwmp
npm --prefix web run build
```

A partir do GenieACS, confirme duas amostras com o mesmo DeviceId, altere a
taxa de uma CPE e verifique que as outras continuam com seus próprios contadores.
