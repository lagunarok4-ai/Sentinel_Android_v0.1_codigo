package br.com.sentinel;

import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.pdf.PdfDocument;
import android.graphics.Paint;
import android.net.Uri;
import android.provider.Settings;
import android.view.View;
import android.view.WindowInsets;
import android.widget.*;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;

public class MainActivity extends Activity {
    private final int BG=0xff101820, PANEL=0xff192730, GREEN=0xff55dbb1, WHITE=0xfff2f7f7, MUTED=0xffa6bbc3, AMBER=0xffffca80;
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private LinearLayout root, results; private TextView status, base; private Button scan, imp, reset, json, pdf, hash;
    private ProgressBar progress; private Audit.Iocs iocs=Audit.Iocs.empty(); private Audit.Result result;
    private Audit.Iocs bundled;
    private byte[] reportBytes; private String reportHash; private boolean busy;
    private static final int IMPORT=10, JSON=11, PDF=12, HASH=13;
    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        ScrollView sv=new ScrollView(this); sv.setFillViewport(true); sv.setBackgroundColor(BG);
        root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setPadding(dp(20),dp(22),dp(20),dp(24)); sv.addView(root);
        setContentView(sv);
        if(android.os.Build.VERSION.SDK_INT>=30) sv.setOnApplyWindowInsetsListener((v,insets)->{ android.graphics.Insets s=insets.getInsets(WindowInsets.Type.systemBars()); v.setPadding(s.left,s.top,s.right,s.bottom); return insets; });
        text(root,"Sentinel",32,GREEN,true);
        LinearLayout intro=card(root); text(intro,"Auditoria do aparelho",21,WHITE,true); text(intro,"Verifique informações acessíveis no seu aparelho, sem root e sem enviar dados à internet.",15,MUTED,false); text(intro,Audit.LIMIT,13,MUTED,false);
        status=text(intro,"Nenhuma análise realizada",16,WHITE,true);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        progress=new ProgressBar(this); progress.setVisibility(View.GONE); intro.addView(progress);
        scan=button(intro,"Iniciar auditoria",true,()->startScan());
        results=card(root); text(results,"Resultados",19,WHITE,true); text(results,"Os achados aparecerão aqui após a auditoria.",14,MUTED,false);
        addNetworkCard();
        LinearLayout bc=card(root); text(bc,"Base de indicadores",19,WHITE,true); base=text(bc,"Nenhuma base de IOC importada. A auditoria de configurações continua disponível.",14,MUTED,false);
        imp=button(bc,"Importar indicadores JSON",false,()->pick(IMPORT,"application/json",null)); reset=button(bc,"Restaurar base incluída",false,()->{iocs=bundled; updateBase(); invalidateReport();});
        LinearLayout ec=card(root); text(ec,"Relatórios locais",19,WHITE,true); text(ec,"O relatório contém nomes de apps e informações do aparelho. Salve em um local seguro; não compartilhe sem revisar.",14,MUTED,false);
        json=button(ec,"Exportar relatório JSON",false,()->pick(JSON,"application/json","sentinel-relatorio.json")); pdf=button(ec,"Exportar resumo PDF",false,()->pick(PDF,"application/pdf","sentinel-resumo.pdf")); hash=button(ec,"Exportar SHA-256 do JSON",false,()->pick(HASH,"text/plain","sentinel-relatorio.sha256"));

        LinearLayout sc=card(root); text(sc,"Revisão no Android",19,WHITE,true); button(sc,"Configurações de segurança",false,()->settings(Settings.ACTION_SECURITY_SETTINGS)); button(sc,"Serviços de acessibilidade",false,()->settings(Settings.ACTION_ACCESSIBILITY_SETTINGS)); button(sc,"Configurações de VPN",false,()->settings(Settings.ACTION_VPN_SETTINGS)); button(sc,"Aplicativos instalados",false,()->settings(Settings.ACTION_MANAGE_APPLICATIONS_SETTINGS));
        text(root,"Sem monitoramento em segundo plano. O Sentinel não desinstala apps, altera configurações ou atribui autoria.",12,MUTED,false);
        try {
            bundled=Audit.Iocs.parse(Audit.readLimited(getAssets().open("novispy.json"), 64 * 1024));
            iocs=bundled;
            updateBase();
        } catch(Exception e) {
            base.setText(R.string.base_error);
        }
        controls();
    }
    private static final int NETWORK_IMPORT=20, NETWORK_EXPORT=21;
    private NetworkReview network;
    private TextView networkStatus;
    private Button networkImport, networkExport;
    private static final String NETWORK_LIMIT = "Catálogo parcial do Android Enterprise. Um destino documentado pode ser usado por vários apps. Divergências merecem revisão e não confirmam espionagem.";
    private void addNetworkCard() {
        LinearLayout box=card(root);
        text(box,"Conexões do celular",19,WHITE,true);
        text(box,"No PCAPdroid, registre o período desejado e exporte o CSV da tela Conexões. A captura sem root ocupa a VPN do Android. Reative o WARP ao terminar.",14,MUTED,false);
        text(box,NETWORK_LIMIT,14,MUTED,false);
        networkImport=button(box,"Comparar conexões do PCAPdroid",false,()->pick(NETWORK_IMPORT,"text/csv",null));
        networkStatus=text(box,"Nenhum registro de rede importado.",14,WHITE,false);
        networkExport=button(box,"Salvar análise de rede",false,()->pick(NETWORK_EXPORT,"text/plain","sentinel-conexoes.txt"));
    }

    private void networkFile(int request, Uri uri) {
        final NetworkReview previous=network;
        setBusy(true);
        worker.execute(()->{
            try {
                if(request==NETWORK_IMPORT) {
                    byte[] raw=Audit.readLimited(getContentResolver().openInputStream(uri),5*1024*1024);
                    NetworkReview parsed=NetworkReview.parse(new String(raw,StandardCharsets.UTF_8));
                    String preview=parsed.format(12);
                    runOnUiThread(()->{
                        if(isDestroyed()) return;
                        network=parsed;
                        networkStatus.setText(preview);
                        setBusy(false);
                    });
                } else {
                    if(previous==null) throw new IOException("Importe o CSV novamente.");
                    try(OutputStream stream=getContentResolver().openOutputStream(uri,"wt")) {
                        if(stream==null) throw new IOException("Destino indisponível.");
                        String report=NETWORK_LIMIT+"\nFonte: "+NetworkReview.SOURCE+"\n"+previous.format(Integer.MAX_VALUE);
                        stream.write(report.getBytes(StandardCharsets.UTF_8));
                    }
                    runOnUiThread(()->{if(!isDestroyed()){setBusy(false);toast("Análise de rede salva.");}});
                }
            } catch(Exception e) {
                runOnUiThread(()->{if(!isDestroyed()){setBusy(false);toast("Falha no arquivo de rede: "+e.getMessage());}});
            }
        });
    }

    private int dp(float x){return (int)(x*getResources().getDisplayMetrics().density+0.5f);}
    private GradientDrawable rounded(int fill,int stroke){GradientDrawable d=new GradientDrawable(); d.setColor(fill); d.setCornerRadius(dp(15)); if(stroke!=0)d.setStroke(dp(1),stroke); return d;}
    private LinearLayout card(LinearLayout parent){LinearLayout l=new LinearLayout(this); l.setOrientation(LinearLayout.VERTICAL); l.setPadding(dp(16),dp(14),dp(16),dp(14)); l.setBackground(rounded(PANEL,0xff304550)); LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.topMargin=dp(14); parent.addView(l,p);return l;}
    private TextView text(LinearLayout l,String s,int size,int color,boolean bold){TextView v=new TextView(this);v.setText(s);v.setTextSize(size);v.setTextColor(color);if(bold)v.setTypeface(Typeface.DEFAULT,Typeface.BOLD);v.setPadding(0,dp(3),0,dp(7));v.setTextIsSelectable(true); l.addView(v,new LinearLayout.LayoutParams(-1,-2));return v;}
    private Button button(LinearLayout l,String s,boolean primary,Runnable action){Button b=new Button(this);b.setText(s);b.setAllCaps(false);b.setTextSize(15);b.setTextColor(primary?BG:WHITE);b.setBackground(rounded(primary?GREEN:0xff263943,primary?0:0xff38515e));b.setMinHeight(dp(48)); b.setPadding(dp(10),dp(7),dp(10),dp(7));LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.topMargin=dp(8);l.addView(b,p);b.setOnClickListener(v->action.run());return b;}
    private void controls(){networkImport.setEnabled(!busy);networkExport.setEnabled(!busy && network!=null);scan.setEnabled(!busy);imp.setEnabled(!busy);reset.setEnabled(!busy&&bundled!=null&&iocs!=bundled);json.setEnabled(!busy&&result!=null);pdf.setEnabled(!busy&&result!=null);hash.setEnabled(!busy&&result!=null);}
    private void setBusy(boolean value){busy=value;progress.setVisibility(value?View.VISIBLE:View.GONE);controls();}
    private void updateBase(){base.setText(getString(R.string.base_summary,iocs.source,iocs.packages.size(),iocs.hashes.size(),iocs.digest,iocs.certificates.size()));controls();}
    private void invalidateReport(){result=null;reportBytes=null;reportHash=null;status.setText(R.string.scan_again);results.removeAllViews();text(results,"Resultados",19,WHITE,true);text(results,"Nenhum relatório atual.",14,MUTED,false);controls();}
    private void startScan(){invalidateReport();setBusy(true);status.setText(R.string.scanning); final Audit.Iocs snapshot=iocs;
        worker.execute(()->{try{Audit.Result r=Audit.run(getApplicationContext(),snapshot);byte[] bytes=r.data.toString(2).getBytes(StandardCharsets.UTF_8);String digest=Audit.sha(bytes);runOnUiThread(()->{if(isDestroyed())return;result=r;reportBytes=bytes;reportHash=digest;render();setBusy(false);});}catch(Exception e){runOnUiThread(()->{if(isDestroyed())return;status.setText(getString(R.string.scan_failed,e.getClass().getSimpleName()));setBusy(false);});}});
    }
    private void render(){status.setText(R.string.scan_complete);results.removeAllViews();text(results,"Resultados",19,WHITE,true);
        text(results,"Confirmação de comprometimento exige análise independente.",14,WHITE,true);
        text(results,result.apps.length()+" aplicativos visíveis  •  "+result.matches+" coincidências IOC",19,GREEN,true);
        text(results,result.reviews+" itens para revisão  •  "+result.errors.length()+" limitações/erros de leitura",14,MUTED,false);
        if(iocs.digest.isEmpty())text(results,"Nenhuma base de IOC foi usada. Zero coincidências não significa ausência de spyware.",14,AMBER,true);
        if(!iocs.hashes.isEmpty())text(results,"APKs: "+result.hashChecked+" hashes calculados; "+result.hashFailed+" falhas de leitura.",14,MUTED,false);
        JSONObject dev=result.data.optJSONObject("device"); text(results,"Android "+dev.optString("android")+"  •  Patch "+dev.optString("security_patch")+"\n"+result.data.optString("vpn"),14,WHITE,false);
        text(results,"SHA-256 do JSON:\n"+reportHash,12,MUTED,false);
        for(String kind:new String[]{"IOC","REVISAR"}){int shown=0;for(int i=0;i<result.findings.length();i++){JSONObject f=result.findings.optJSONObject(i);if(!kind.equals(f.optString("type")))continue;if(shown++>=80)continue;LinearLayout c=card(results);text(c,kind.equals("IOC")?"COINCIDÊNCIA — VALIDAR":"REVISAR — NÃO É PROVA",11,AMBER,true);text(c,f.optString("subject"),15,WHITE,true);text(c,f.optString("description"),13,MUTED,false);}if(shown>80)text(results,"Mais "+(shown-80)+" itens no relatório JSON.",13,MUTED,false);}
        if(result.findings.length()==0)text(results,"Nenhum item identificado pelos testes executados. Isso não exclui comprometimento.",14,MUTED,false);
        for(int i=0;i<Math.min(20,result.errors.length());i++)text(results,result.errors.optString(i),12,AMBER,false);
        button(results,"Ver inventário de aplicativos",false,()->showApps());
    }
    private void showApps(){if(result==null)return;String[] rows=new String[result.apps.length()];for(int i=0;i<rows.length;i++){JSONObject a=result.apps.optJSONObject(i);rows[i]=a.optString("label")+"\n"+a.optString("package")+(a.optBoolean("system")?" (sistema)":"");}new android.app.AlertDialog.Builder(this).setTitle("Aplicativos visíveis ("+rows.length+")").setItems(rows,(d,pos)->{String p=result.apps.optJSONObject(pos).optString("package");try{startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:"+p)));}catch(Exception e){toast("Configuração indisponível.");}}).setNegativeButton("Fechar",null).show();}
    private void settings(String action){try{startActivity(new Intent(action));}catch(Exception e){toast("Configuração indisponível neste aparelho.");}}
    private void pick(int request,String mime,String name){Intent i=new Intent((request==IMPORT||request==NETWORK_IMPORT)?Intent.ACTION_OPEN_DOCUMENT:Intent.ACTION_CREATE_DOCUMENT);i.addCategory(Intent.CATEGORY_OPENABLE);i.putExtra(Intent.EXTRA_LOCAL_ONLY,true);i.setType((request==IMPORT||request==NETWORK_IMPORT)?"*/*":mime);if(name!=null)i.putExtra(Intent.EXTRA_TITLE,name);try{startActivityForResult(i,request);}catch(Exception e){toast("Seletor de arquivos indisponível.");}}
    @Override protected void onActivityResult(int request,int code,Intent intent){super.onActivityResult(request,code,intent);if(code!=RESULT_OK||intent==null||intent.getData()==null||busy)return;Uri uri=intent.getData();
        if(!"content".equals(uri.getScheme())){toast("Selecione um documento pelo seletor do Android.");return;}
        if(request==NETWORK_IMPORT || request==NETWORK_EXPORT){networkFile(request,uri);return;}
        if(request==IMPORT){setBusy(true);worker.execute(()->{try{Audit.Iocs v=Audit.Iocs.parse(Audit.readLimited(getContentResolver().openInputStream(uri),5*1024*1024));runOnUiThread(()->{if(isDestroyed())return;iocs=v;updateBase();invalidateReport();setBusy(false);toast("Base importada; verifique a confiabilidade da fonte.");});}catch(Exception e){runOnUiThread(()->{if(isDestroyed())return;setBusy(false);toast("Base inválida: "+e.getMessage());});}});return;}
        if(result==null)return;final Audit.Result r=result;final byte[] bytes=reportBytes;final String digest=reportHash;setBusy(true);worker.execute(()->{try(OutputStream out=getContentResolver().openOutputStream(uri,"wt")){if(out==null)throw new IOException("Arquivo indisponível");if(request==JSON)out.write(bytes);else if(request==HASH)out.write((digest+"  sentinel-relatorio.json\n").getBytes(StandardCharsets.UTF_8));else if(request==PDF)writePdf(r,digest,out);else throw new IOException("Formato inválido");out.flush();}catch(Exception e){runOnUiThread(()->{if(isDestroyed())return;setBusy(false);toast("Não foi possível salvar o relatório.");});return;}runOnUiThread(()->{if(isDestroyed())return;setBusy(false);toast("Relatório salvo.");});});
    }
    private void writePdf(Audit.Result r,String digest,OutputStream out)throws IOException{ArrayList<String> lines=new ArrayList<>();lines.add("SENTINEL | Resumo de auditoria v0.4");lines.add("Início UTC: "+r.data.optString("started_utc"));lines.add("Fim UTC: "+r.data.optString("finished_utc"));lines.add("Dispositivo: "+r.data.optJSONObject("device").optString("model"));lines.add("Base IOC: "+r.data.optJSONObject("ioc_base").optString("source"));lines.add("Aplicativos visíveis: "+r.apps.length()+" | Coincidências: "+r.matches+" | Revisões: "+r.reviews);lines.add("Erros de leitura: "+r.errors.length());lines.add("SHA-256 do relatório JSON (não deste PDF): "+digest);lines.add(Audit.LIMIT);lines.add("Dados sensíveis: preserve e compartilhe apenas com autorização.");for(int i=0;i<r.findings.length();i++){JSONObject f=r.findings.optJSONObject(i);lines.add(f.optString("type")+" | "+f.optString("subject")+" | "+f.optString("description"));}for(int i=0;i<r.errors.length();i++)lines.add("Erro: "+r.errors.optString(i));lines.add("Inventário completo disponível no JSON.");
        Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);p.setTextSize(10);p.setColor(Color.BLACK);ArrayList<String> wrapped=new ArrayList<>();for(String line:lines){String clean=line.replace('\n',' ');while(!clean.isEmpty()){int n=p.breakText(clean,true,510,null);if(n<=0)n=1;if(n<clean.length()){int space=clean.lastIndexOf(' ',n-1);if(space>0)n=space;}wrapped.add(clean.substring(0,n));clean=clean.substring(n).trim();}wrapped.add("");}PdfDocument doc=new PdfDocument();try{int pos=0,pageNo=1;while(pos<wrapped.size()){PdfDocument.Page pg=doc.startPage(new PdfDocument.PageInfo.Builder(595,842,pageNo).create());int y=45;while(pos<wrapped.size()&&y<790){pg.getCanvas().drawText(wrapped.get(pos++),42,y,p);y+=14;}pg.getCanvas().drawText("Sentinel | "+pageNo,42,817,p);doc.finishPage(pg);pageNo++;}doc.writeTo(out);}finally{doc.close();}}
    private void toast(String s){Toast.makeText(this,s,Toast.LENGTH_LONG).show();}
    @Override protected void onDestroy(){super.onDestroy();worker.shutdownNow();}
}
