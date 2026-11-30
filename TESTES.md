# Relatório de testes do Sentinel

## Sentinel 0.3.0 — comparação de conexões

O conjunto de regressão inclui três testes da análise de rede e seis da auditoria local. Os registros de rede de teste são sintéticos, com IPs reservados para documentação. Os cenários cobrem normalização de maiúsculas e ponto final, porta FCM documentada e divergente, domínio com sufixo enganoso, consulta DNS, ausência de domínio, CSV incompatível ou vazio, linha malformada, UTF-8 com BOM, quebras de linha CRLF, coluna opcional e contagem repetida.

O teste de interface instala o APK no Android 15, executa a auditoria, importa um CSV pelo seletor de arquivos e confere a atribuição do pacote e o alerta de porta divergente.

A [execução 46445179733](https://github.com/lagunarok4-ai/Sentinel_Android_v0.1_codigo/actions/runs/46445179733) concluiu a compilação, os testes unitários, o lint, a verificação de assinatura e o teste no emulador com sucesso. APK de debug da revisão `6796d39`, SHA-256 `3f3ffb4ac34471bad485ad38fd073e568c62a4856782c3d4ecd87ca22d415aa1`. Nenhum tráfego de um aparelho físico foi analisado nessa validação.

## Sentinel 0.2.0

## Resultado da compilação local

Revisão de código `9f944707c95783959624d81ff4dea32b0e1a343e`, em 28/11/2026. Ambiente Linux, JDK 17, Gradle 8.9, AGP 8.7.3 e plataforma Android 35. Mínimo declarado no APK: API 26.

| Verificação | Resultado |
|---|---|
| `:app:assembleDebug` | APK gerado |
| `:app:testDebugUnitTest` | 6 testes executados, 0 falhas, 0 ignorados |
| `:app:lintDebug` | Sem erros ou avisos |
| `apksigner verify --verbose` e `zipalign -c 4` | Assinatura v2 e alinhamento verificados |
| Manifesto do APK | Apenas QUERY_ALL_PACKAGES e ACCESS_NETWORK_STATE |
| Base dentro do APK | Quatro nomes de pacote iguais aos padrões app:id do STIX NoviSpy fixado no README |

Os testes unitários cobrem igualdade exata do nome de pacote, normalização de hash, indicadores inválidos ou vazios, profundidade excessiva de JSON, limite de leitura e contagem separada de alertas e IOCs.

## APK entregue e teste em emulador

A [execução 46168037098 no GitHub Actions](https://github.com/lagunarok4-ai/Sentinel_Android_v0.1_codigo/actions/runs/46168037098) compilou a revisão acima. O segundo job baixou o APK produzido pelo primeiro, instalou-o em um emulador Android 15 (API 35), abriu a atividade principal, acionou **Iniciar auditoria** e verificou na tela a conclusão e a mensagem sobre validação independente. Ambos os jobs passaram.

O arquivo entregue é o APK de debug dessa execução, com 32.206 bytes. A assinatura v2, o alinhamento, o manifesto, a base incluída e o hash foram verificados após o download. SHA-256 do APK:

```text
6fb88eceda08aaa5358481c74dee4ee6821f36174f0b3ad24a0667951f0928a1
```

## Roteiro manual para aparelhos de teste

1. Compilar `assembleDebug` e `lintDebug` no GitHub Actions. Confirmar a assinatura de debug e a instalação em aparelho ou emulador Android 8+, incluindo uma versão recente (Android 15/16).
2. Abrir o app: sem auditoria, exportações devem estar desabilitadas. Verificar que o app não solicita câmera, microfone, SMS, localização ou acessibilidade.
3. Rodar auditoria com a base incluída: deve mostrar inventário, itens de revisão e a fonte NoviSpy com quatro pacotes. Nenhum item de revisão deve afirmar infecção.
4. Importar `iocs-exemplo.json`: a fonte deve ser identificada como fictícia. Reexecutar a auditoria. Não é esperado encontrar `org.example.ficticio` em um dispositivo comum.
5. Em um aparelho de teste, exportar JSON e copiar um nome de pacote benigno visível para uma nova base de teste. Importar e verificar coincidência exata e a ressalva sobre validação. Para testar hash, usar SHA-256 conhecido de APK benigno instalado no dispositivo de teste. Comparar o resultado com ferramenta independente.
6. Importar JSON inválido ou hash de comprimento errado: mostrar erro sem substituir a base válida anterior. Restaurar a base incluída: relatório anterior deve ser invalidado.
7. Exportar JSON, PDF e SHA-256; abrir os arquivos, verificar caracteres e múltiplas páginas, conferir hash por ferramenta independente. Cancelar o seletor sem perder o relatório.
8. Verificar atalhos de configurações e comportamento se um fabricante não oferecer a tela. Testar rotação, modo avião e leitura de APKs inacessíveis.
9. Confirmar que nenhuma comunicação de rede é iniciada pelo app, que não há serviço em segundo plano e que o relatório não contém conteúdo de mensagens, localização ou identificador persistente.
10. Comparar uma amostra de permissões e inventário com as telas de configurações do Android; documentar diferenças de visibilidade e versão.

Ainda falta validar em aparelho físico, incluindo exportação e reabertura dos relatórios JSON/PDF, comparação independente do hash exportado, permissões especiais e diferenças entre fabricantes. Nenhum exemplar de spyware foi executado. Os testes não medem sensibilidade para Pegasus ou outras famílias.
