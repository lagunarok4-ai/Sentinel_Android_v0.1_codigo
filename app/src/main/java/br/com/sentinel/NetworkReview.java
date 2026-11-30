package br.com.sentinel;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.util.*;
import java.util.regex.Pattern;

/** Interpreta exclusivamente a tabela de conexões exportada pelo PCAPdroid. */
final class NetworkReview {
    static final String HEADER = "IPProto,SrcIP,SrcPort,DstIp,DstPort,UID,App,PackageName,Proto,Status,Info,BytesSent,BytesRcvd,PktsSent,PktsRcvd,FirstSeen,LastSeen";
    static final String SOURCE = "https://support.google.com/work/android/answer/10513641";
    private static final Pattern HOST = Pattern.compile("(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?");
    private static final Map<String,String> CATALOG = new HashMap<>();
    static {
        for (String host : Arrays.asList("connectivitycheck.android.com","connectivitycheck.gstatic.com","www.google.com"))
            CATALOG.put(host, "Verificação de conectividade");
        for (String host : Arrays.asList("mtalk.google.com","mtalk4.google.com","mtalk-staging.google.com","mtalk-dev.google.com"))
            CATALOG.put(host,"Notificações FCM");
        for (int i=1; i<=8; i++) CATALOG.put("alt"+i+"-mtalk.google.com","Notificações FCM");
        for (int i=2; i<=6; i++) CATALOG.put("clients"+i+".google.com","Serviços compartilhados do Google");
        CATALOG.put("chromiumdash.appspot.com","Atualizações do Chrome");
        for (String host : Arrays.asList("ota.googlezip.net","ota-cache1.googlezip.net","ota-cache3.googlezip.net"))
            CATALOG.put(host,"Atualização do sistema");
    }

    enum Kind {
        REVIEW("Revisar porta ou protocolo"), UNKNOWN("Fora do catálogo"), IP("Sem domínio comparável"), MATCH("Destino documentado");
        final String label;
        Kind(String label) { this.label=label; }
    }

    final EnumMap<Kind,Map<String,Integer>> groups = new EnumMap<>(Kind.class);
    int rows, skipped;

    NetworkReview() {
        for (Kind kind : Kind.values()) groups.put(kind,new TreeMap<>());
    }

    static NetworkReview parse(String csv) throws IOException {
        BufferedReader input = new BufferedReader(new StringReader(csv));
        String header = input.readLine();
        if (header != null && header.startsWith("\ufeff")) header = header.substring(1);
        boolean extended = (HEADER+",Malicious").equals(header);
        if (!extended && !HEADER.equals(header)) throw new IOException("Selecione o CSV da tela Conexões do PCAPdroid.");
        NetworkReview result = new NetworkReview();
        String line;
        while ((line=input.readLine())!=null) {
            if (line.trim().isEmpty()) continue;
            if (result.rows+result.skipped >= 30000) throw new IOException("Exporte até 30 mil conexões por arquivo.");
            if (line.length()>16384) { result.skipped++; continue; }
            String[] fields=line.split(",",19);
            if (fields.length!=(extended?18:17) || !result.add(fields)) result.skipped++;
            else result.rows++;
        }
        if (result.rows==0) throw new IOException("Nenhuma conexão válida no CSV.");
        return result;
    }

    private boolean add(String[] f) {
        int port, protocol;
        try { port=Integer.parseInt(f[4]); protocol=Integer.parseInt(f[0]); }
        catch(NumberFormatException e) { return false; }
        if (port<0 || port>65535 || protocol<0 || protocol>255 ||
                !f[3].matches("[0-9a-fA-F:.]{2,45}") || !f[5].matches("-?[0-9]{1,10}")) return false;
        String host=f[10].trim().toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) host=host.substring(0,host.length()-1);
        // Info pode descrever a pergunta DNS enviada ao resolvedor, em vez do servidor remoto.
        boolean usable = !f[8].equalsIgnoreCase("DNS") && port!=53 && HOST.matcher(host).matches();
        String purpose=usable ? CATALOG.get(host) : null;
        Kind kind;
        if (!usable) kind=Kind.IP;
        else if (purpose==null) kind=Kind.UNKNOWN;
        else if (protocol==6 && (port==443 || (purpose.equals("Notificações FCM") && port>=5228 && port<=5230))) kind=Kind.MATCH;
        else kind=Kind.REVIEW;
        String app=f[7].matches("[a-zA-Z0-9_.:-]{1,255}") ? f[7] : "UID "+f[5];
        String transport=protocol==6?"TCP":protocol==17?"UDP":"IP "+protocol;
        String key=app+" → "+(usable?host+" · ":"")+f[3]+" · "+transport+"/"+port+(purpose==null?"":" · "+purpose);
        groups.get(kind).merge(key,1,Integer::sum);
        return true;
    }

    String summary() {
        return rows+" conexões analisadas · "+skipped+" linhas ignoradas";
    }

    String format(int limit) {
        StringBuilder out=new StringBuilder(summary());
        for (Kind kind : Kind.values()) {
            Map<String,Integer> entries=groups.get(kind);
            out.append("\n\n").append(kind.label).append(" · ").append(entries.size()).append(" grupos");
            int shown=0;
            for (Map.Entry<String,Integer> entry:entries.entrySet()) {
                if (shown++==limit) { out.append("\nDemais grupos no relatório exportado."); break; }
                out.append("\n").append(entry.getKey()).append(" (").append(entry.getValue()).append("×)");
            }
        }
        return out.toString();
    }
}
