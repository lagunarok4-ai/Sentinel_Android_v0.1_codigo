# Roteiro de testes antes do uso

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

Nenhum desses testes em dispositivo foi executado na criação do pacote. Use dados fictícios ou aparelhos de teste para validação inicial.
