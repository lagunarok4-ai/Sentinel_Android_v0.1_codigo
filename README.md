# Sentinel • Android 0.2.0

Primeira versão experimental de um auditor local para o próprio telefone ou um telefone cujo titular autorizou expressamente a análise. Não é antivírus certificado, detector específico de Pegasus, nem ferramenta para atribuir vigilância a uma pessoa ou instituição.

## Recursos

- Inventário de pacotes visíveis do perfil Android atual, nomes, versões, datas de instalação e atualização e origem de instalação quando disponível.
- Permissões sensíveis solicitadas e concedidas pelo PackageManager (acessos especiais solicitados são separados; seu estado real não é verificado).
- Serviços de acessibilidade habilitados, administradores visíveis, VPN visível, versão do Android e patch de segurança, estado da depuração USB e opções de desenvolvimento quando acessível.
- Comparação exata com nomes de pacotes e SHA-256 de APKs base e splits, com a base incluída ou uma base JSON selecionada. Hashes são calculados somente se a base contém hashes.
- Inventário completo e achados em JSON, resumo PDF e SHA-256 do JSON. Os resultados e a base ficam em memória enquanto o app está aberto. Exporte antes de fechar. Nenhuma transmissão automática, captura de comunicações ou alteração no sistema.

## Compilar sem Android Studio (GitHub Actions)

1. Na aba **Actions**, selecione **Compilar Sentinel APK**, depois **Run workflow**, ou aguarde o workflow disparado pelo push na branch `main`/`master`.
2. Após o job terminar com sucesso, abra a execução e baixe o artefato `Sentinel-debug-APK` em **Artifacts**. Extraia o ZIP de artefato: o arquivo `app-debug.apk` é o instalador de teste.
3. Instale somente o APK que você mesmo compilou, de origem confiável. Se o Android pedir autorização de instalação de fonte externa, conceda-a apenas ao instalador necessário e revogue-a depois.

GitHub Actions usa JDK 17, Gradle 8.9, SDK 35 e executa compilação e lint. Pode haver limites de minutos de acordo com o plano GitHub. O APK debug é assinado com uma chave de teste, não indicado para distribuição pública. A chave pode mudar a cada build na nuvem, exigindo desinstalação para atualizar (exporte os relatórios antes). Não há workflow de publicação.

## Compilação local

Requer JDK 17, Gradle 8.9 e SDK Android com plataforma 35 e build-tools 35.0.0. Configure `ANDROID_HOME` ou `local.properties` (`sdk.dir=...`). Na raiz do projeto:

```sh
gradle :app:testDebugUnitTest :app:assembleDebug :app:lintDebug
```

Resultado esperado: `app/build/outputs/apk/debug/app-debug.apk`. No Android Studio, abra a raiz como projeto Gradle; use Gradle 8.9 localmente ou gere o wrapper com `gradle wrapper --gradle-version 8.9`. O wrapper binário não está incluído. Android 8.0+ (API 26), target API 35. Java 17 e UI Android nativa, sem dependências de runtime externas.

## Importação de indicadores (IOCs)

O APK inclui os quatro nomes de pacote da investigação NoviSpy, de dezembro de 2024. A base fica em `app/src/main/assets/novispy.json`. A comparação usa o identificador completo, com distinção de maiúsculas e minúsculas. Para reproduzir a seleção, extraia apenas os padrões STIX de igualdade simples com `app:id` da revisão abaixo. Domínios, certificados e hashes genéricos de arquivo ficaram fora da seleção. A base incluída não cobre Pegasus. Uma importação substitui a base durante a sessão. O botão **Restaurar base incluída** recupera a seleção original e invalida o relatório anterior.

Fonte primária — [Amnesty International Security Lab, NoviSpy, revisão fixa](https://github.com/AmnestyTech/investigations/blob/3d8f248a0d015f183724ae7d096a5c46a8bb5fc7/2024-12-16_serbia_novispy/novispy.stix2). SHA-256 do arquivo STIX de origem: `02bfceea5a2c32b159f11569736448398e35e7f0fc7d137385b943ec60697360`.

O importador aceita JSON no formato abaixo. `iocs-exemplo.json` contém um pacote fictício apenas para testar a importação. Não contém indicadores reais de Pegasus nem de qualquer outra campanha. Não confunda esse teste com uma análise de ameaças reais.

```json
{
  "source": "Nome e data de uma fonte verificável",
  "packages": ["org.example.ficticio"],
  "apk_sha256": []
}
```

Ambas as listas são obrigatórias, ao menos uma deve conter valores. `apk_sha256` recebe apenas hashes hexadecimais SHA-256 de 64 caracteres referentes a arquivos APK; não use hashes de certificados, outros arquivos ou domínios. O limite de importação é 5 MB / 100.000 indicadores. O aplicativo não valida a reputação da fonte nem a autenticidade criptográfica da base, apenas registra seu hash. Use indicadores de fontes confiáveis; evite listas aleatórias. A base pode ser substituída manualmente e uma nova auditoria é necessária.

## Investigação complementar com AndroidQF e MVT

Em um computador de confiança, o AndroidQF coleta artefatos do aparelho por USB com depuração autorizada. Preserve a pasta original da coleta e trabalhe sobre uma cópia. Com o MVT instalado e as bases de indicadores preparadas no computador, execute:

```sh
mvt-android check-androidqf /caminho/para/copia-da-coleta
```

O comando recebe a pasta gerada pelo AndroidQF. Guarde o JSON do Sentinel separadamente para comparar nomes de pacotes e horários. O aplicativo não inicia ADB nem envia o inventário. Para análise local, omita consultas opcionais a serviços externos como VirusTotal. A confirmação de comprometimento depende de interpretação dos artefatos e de sua procedência.

[Metodologia Android do MVT](https://docs.mvt.re/en/latest/android/methodology/) · [AndroidQF](https://github.com/mvt-project/androidqf)

## Interpretar e preservar resultados

- `REVISAR`: configuração ou permissão que pode ter uso legítimo. Não é um diagnóstico. Por exemplo, leitores de tela usam acessibilidade e apps de trabalho podem ser administradores.
- `IOC`: coincidência literal com a base fornecida. Nome de pacote pode ser reutilizado; hash identifica bytes, não autoria nem atividade atual. Valide a fonte e o contexto.
- Zero coincidências, especialmente sem base, não descarta comprometimento. As APIs normais não examinam kernel, processos ocultos, mensagens ou exploração zero-click. VPN observada não informa fornecedor nem destinos. O Android e o fabricante podem limitar a visibilidade.
- O hash do JSON verifica alterações após exportação, mas não comprova autenticidade, cadeia de custódia ou integridade do próprio sistema. No Windows use `Get-FileHash -Algorithm SHA256 .\sentinel-relatorio.json`; compare com o `.sha256` exportado. Guarde originais em local seguro. Relatórios podem revelar dados pessoais; não publique em repositórios.
- Em caso de suspeita concreta e necessidade de preservar evidências, evite root, redefinição de fábrica, desinstalações e alterações não orientadas por especialista. A própria instalação de um app modifica o estado do aparelho. Para investigação sensível, priorize orientação de especialista antes de instalar.

## Privacidade e permissões

`QUERY_ALL_PACKAGES`: inventário de apps, sujeito às regras do Google Play em caso de publicação. `ACCESS_NETWORK_STATE`: observação do estado de rede visível. Nenhuma permissão INTERNET, SMS, câmera, microfone ou localização; o app não solicita acessibilidade, root, VPN ou administração de dispositivo. O seletor de arquivos do Android pode oferecer serviços de nuvem; escolha armazenamento local para manter relatórios no aparelho.

## Estado de validação

Consulte [o relatório de testes e o roteiro de validação](TESTES.md).
