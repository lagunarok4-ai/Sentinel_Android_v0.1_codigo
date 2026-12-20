package br.com.sentinel;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;
import org.json.*;
import java.io.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

final class Audit {
    static final String[] SENSITIVE = {"android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_CALL_LOG", "android.permission.READ_CONTACTS", "android.permission.READ_PHONE_STATE", "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_EXTERNAL_STORAGE", "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES"};
    static final Pattern SHA = Pattern.compile("[a-fA-F0-9]{64}");
    static final Pattern PKG = Pattern.compile("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+");
    static final String LIMIT = "Auditoria do perfil atual, sem root. Não detecta processos ocultos, tráfego de outros apps, exploits zero-click ou comprometimento do kernel. Ausência de achados não descarta espionagem; coincidências de IOC exigem validação independente. Não atribui autoria.";
    static class Iocs {
        final Set<String> packages = new HashSet<>(), hashes = new HashSet<>();
        final Set<String> certificates = new HashSet<>();
        final String source, digest;
        Iocs(String source, String digest) { this.source=source; this.digest=digest; }
        static Iocs empty() { return new Iocs("Nenhuma base carregada", ""); }
        // A base contém apenas um objeto e listas de strings. Limite a profundidade
        // antes de entregar dados externos ao analisador recursivo do Android.
        private static void checkNesting(String json) throws IOException {
            int depth = 0;
            boolean inString = false;
            for (int i = 0; i < json.length(); i++) {
                char c = json.charAt(i);
                if (inString) {
                    if (c == '\\') i++;
                    else if (c == '"') inString = false;
                } else if (c == '"') {
                    inString = true;
                } else if (c == '{' || c == '[') {
                    if (++depth > 2) throw new IOException("Estrutura de base inválida.");
                } else if (c == '}' || c == ']') {
                    if (--depth < 0) throw new IOException("Estrutura de base inválida.");
                } else if (c == '/' || c == '#' || c == '\'') {
                    throw new IOException("Use JSON com aspas duplas e sem comentários.");
                }
            }
            if (inString || depth != 0) throw new IOException("Documento incompleto.");
        }
        static Iocs parse(byte[] raw) throws Exception {
            String json = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
            checkNesting(json);
            JSONObject j = new JSONObject(json);
            String source=j.getString("source").trim();
            if(source.isEmpty() || source.length()>500) throw new IOException("Informe uma fonte válida (até 500 caracteres).");
            JSONArray p=j.getJSONArray("packages"), h=j.getJSONArray("apk_sha256");
            JSONArray certs = j.has("cert_sha256") ? j.getJSONArray("cert_sha256") : new JSONArray();
            if((long)p.length()+h.length()+certs.length()>100000) throw new IOException("Base excede 100.000 indicadores.");
            Iocs out=new Iocs(source, sha(raw));
            for(int i=0;i<p.length();i++) { String s=p.getString(i).trim(); if(!PKG.matcher(s).matches()) throw new IOException("Nome de pacote inválido: "+s); out.packages.add(s); }
            for(int i=0;i<h.length();i++) { String s=h.getString(i).trim(); if(!SHA.matcher(s).matches()) throw new IOException("Hash inválido na posição "+i); out.hashes.add(s.toLowerCase(Locale.ROOT)); }
            for (int i = 0; i < certs.length(); i++) {
                Object value = certs.get(i);
                if (!(value instanceof String) || !SHA.matcher((String)value).matches())
                    throw new IOException("SHA-256 de certificado inválido na posição " + i);
                out.certificates.add(((String)value).toLowerCase(Locale.ROOT));
            }
            if(out.packages.isEmpty() && out.hashes.isEmpty() && out.certificates.isEmpty()) throw new IOException("A base não contém indicadores.");
            return out;
        }
    }
    static class Result {
        final JSONObject data = new JSONObject();
        final JSONArray apps = new JSONArray(), findings = new JSONArray(), errors = new JSONArray();
        int matches=0, reviews=0, hashChecked=0, hashFailed=0;
        void finding(String type, String subject, String description) throws JSONException {
            findings.put(new JSONObject().put("type",type).put("subject",subject).put("description",description));
            if(type.equals("IOC")) matches++; else if(type.equals("REVISAR")) reviews++;
        }
        void error(String area, Exception e) { errors.put(area+": "+e.getClass().getSimpleName()); }
    }
    static Result run(Context c, Iocs iocs) throws Exception {
        Result r=new Result(); PackageManager pm=c.getPackageManager();
        r.data.put("schema",1).put("app_version","0.4.0").put("started_utc",Instant.now().toString()).put("limitations",LIMIT);
        JSONObject device=new JSONObject().put("manufacturer",Build.MANUFACTURER).put("model",Build.MODEL).put("android",Build.VERSION.RELEASE).put("sdk",Build.VERSION.SDK_INT).put("security_patch",Build.VERSION.SECURITY_PATCH);
        try { device.put("adb_enabled",Settings.Global.getInt(c.getContentResolver(),Settings.Global.ADB_ENABLED,0)!=0); } catch(Exception e) { r.error("Estado ADB",e); }
        try { device.put("developer_options",Settings.Global.getInt(c.getContentResolver(),Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,0)!=0); } catch(Exception e) { r.error("Opções desenvolvedor",e); }
        r.data.put("device",device);
        r.data.put("ioc_base",new JSONObject().put("source",iocs.source).put("sha256",iocs.digest).put("package_count",iocs.packages.size()).put("apk_hash_count",iocs.hashes.size()).put("certificate_count",iocs.certificates.size()));
        List<PackageInfo> packages=new ArrayList<>();
        int flags = PackageManager.GET_PERMISSIONS;
        if (!iocs.certificates.isEmpty()) flags |= Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES;
        try { packages.addAll(pm.getInstalledPackages(flags)); } catch(Exception e) { r.error("Inventário de pacotes",e); }
        packages.sort(Comparator.comparing(p->p.packageName));
        for(PackageInfo p:packages) {
            try {
                ApplicationInfo a=p.applicationInfo; if(a==null) continue;
                boolean system=(a.flags & ApplicationInfo.FLAG_SYSTEM)!=0;
                String label=String.valueOf(a.loadLabel(pm));
                JSONObject app=new JSONObject().put("package",p.packageName).put("label",label).put("system",system).put("enabled",a.enabled).put("version",p.versionName==null?"":p.versionName).put("version_code",Build.VERSION.SDK_INT>=28?p.getLongVersionCode():p.versionCode).put("first_install_utc",Instant.ofEpochMilli(p.firstInstallTime).toString()).put("last_update_utc",Instant.ofEpochMilli(p.lastUpdateTime).toString());
                try { String installer=Build.VERSION.SDK_INT>=30?pm.getInstallSourceInfo(p.packageName).getInstallingPackageName():pm.getInstallerPackageName(p.packageName); app.put("installer",installer==null?JSONObject.NULL:installer); } catch(Exception e) { app.put("installer",JSONObject.NULL); }
                JSONArray requested=new JSONArray(), granted=new JSONArray(), special=new JSONArray();
                if(p.requestedPermissions!=null) for(int i=0;i<p.requestedPermissions.length;i++) {
                    String perm=p.requestedPermissions[i];
                    if(!Arrays.asList(SENSITIVE).contains(perm)) continue;
                    requested.put(perm);
                    if(perm.equals("android.permission.MANAGE_EXTERNAL_STORAGE") || perm.equals("android.permission.SYSTEM_ALERT_WINDOW") || perm.equals("android.permission.REQUEST_INSTALL_PACKAGES")) { special.put(perm); continue; }
                    if(p.requestedPermissionsFlags!=null && i<p.requestedPermissionsFlags.length && (p.requestedPermissionsFlags[i]&PackageInfo.REQUESTED_PERMISSION_GRANTED)!=0) granted.put(perm);
                }
                app.put("sensitive_requested",requested).put("sensitive_granted",granted).put("special_access_requested_not_verified",special);
                if(!system && granted.length()>0 && !p.packageName.equals(c.getPackageName())) r.finding("REVISAR",p.packageName,label+" possui "+granted.length()+" permissões sensíveis concedidas. Permissões podem ser legítimas; confira a finalidade do app.");
                if(iocs.packages.contains(p.packageName)) r.finding("IOC",p.packageName,"Nome de pacote coincide exatamente com a base selecionada. Não confirma identidade ou infecção.");
                if (!iocs.certificates.isEmpty()) {
                    try { checkCertificates(p, app, iocs, r); }
                    catch (Exception e) { r.error("Certificados de " + p.packageName, e); }
                }
                if(!iocs.hashes.isEmpty()) {
                    JSONArray apkHashes=new JSONArray(); List<String> paths=new ArrayList<>(); if(a.sourceDir!=null) paths.add(a.sourceDir); if(a.splitSourceDirs!=null) Collections.addAll(paths,a.splitSourceDirs);
                    if(paths.isEmpty()) { r.hashFailed++; r.errors.put("APK inacessível: "+p.packageName); }
                    for(String path:paths) {
                        try { String hash=shaFile(new File(path)); r.hashChecked++; apkHashes.put(new JSONObject().put("file",new File(path).getName()).put("sha256",hash)); if(iocs.hashes.contains(hash)) r.finding("IOC",p.packageName,"SHA-256 de "+new File(path).getName()+" coincide com a base selecionada: "+hash); }
                        catch(Exception e) { r.hashFailed++; r.error("Hash APK "+p.packageName,e); }
                    }
                    app.put("apk_hashes",apkHashes);
                }
                r.apps.put(app);
            } catch(Exception e) { r.error("Pacote "+p.packageName,e); }
        }
        JSONArray accessibility=new JSONArray();
        try {
            AccessibilityManager am=c.getSystemService(AccessibilityManager.class);
            for(AccessibilityServiceInfo s:am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
                String id=s.getId(); if(id==null) id="Desconhecido";
                accessibility.put(id);
                List<String> capabilities = new ArrayList<>();
                int caps = s.getCapabilities();
                if ((caps & AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0)
                    capabilities.add("ler conteúdo de janelas");
                if (Build.VERSION.SDK_INT >= 30 && (caps & AccessibilityServiceInfo.CAPABILITY_CAN_TAKE_SCREENSHOT) != 0)
                    capabilities.add("capturar a tela");
                String detail = capabilities.isEmpty() ? "" : " Capacidades declaradas: " + String.join(", ", capabilities) + ".";
                r.finding("REVISAR", id, "Serviço de acessibilidade habilitado." + detail
                        + " Confira se reconhece o serviço. Uma capacidade declarada não comprova uso.");
            }
        } catch(Exception e) { r.error("Acessibilidade",e); }
        JSONArray admins=new JSONArray();
        try { DevicePolicyManager d=c.getSystemService(DevicePolicyManager.class); List<android.content.ComponentName> list=d.getActiveAdmins(); if(list!=null) for(android.content.ComponentName n:list) { String id=n.flattenToShortString(); admins.put(id); r.finding("REVISAR",id,"Administrador de dispositivo ativo, conforme visibilidade da API. Revise a origem."); } } catch(Exception e) { r.error("Administradores",e); }
        String vpn="Não observada nas redes visíveis";
        try { ConnectivityManager cm=c.getSystemService(ConnectivityManager.class); for(Network n:cm.getAllNetworks()) { NetworkCapabilities cap=cm.getNetworkCapabilities(n); if(cap!=null&&cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) { vpn="VPN observada"; r.finding("REVISAR","VPN","VPN visível para este app. Não identifica o fornecedor nem comprova vigilância."); break; } } } catch(Exception e) { vpn="Não verificável"; r.error("VPN",e); }
        r.data.put("accessibility_enabled",accessibility).put("active_admins_visible",admins).put("vpn",vpn).put("apps",r.apps).put("findings",r.findings).put("errors",r.errors).put("finished_utc",Instant.now().toString());
        r.data.put("compromise_assessment","Requer validação forense independente");
        r.data.put("summary",new JSONObject().put("apps_visible",r.apps.length()).put("ioc_matches",r.matches).put("review_items",r.reviews).put("apk_hashes_checked",r.hashChecked).put("apk_hashes_failed",r.hashFailed).put("errors",r.errors.length()));
        return r;
    }
    private static void checkCertificates(PackageInfo pkg, JSONObject app, Iocs base, Result result) throws Exception {
        Map<String,String> signers = new LinkedHashMap<>();
        if (Build.VERSION.SDK_INT >= 28 && pkg.signingInfo != null) {
            collectSigners(signers, pkg.signingInfo.getApkContentsSigners(), "atual");
            if (!pkg.signingInfo.hasMultipleSigners())
                collectSigners(signers, pkg.signingInfo.getSigningCertificateHistory(), "histórico");
        } else if (Build.VERSION.SDK_INT < 28) {
            collectSigners(signers, pkg.signatures, "informado pela API legada");
        }
        JSONArray entries = new JSONArray();
        app.put("signing_certificates", entries);
        if (signers.isEmpty()) result.errors.put("Certificado indisponível: " + pkg.packageName);
        for (Map.Entry<String,String> signer : signers.entrySet()) {
            entries.put(new JSONObject().put("sha256", signer.getKey()).put("status", signer.getValue()));
            if (base.certificates.contains(signer.getKey()))
                result.finding("IOC", pkg.packageName, "Certificado " + signer.getValue()
                        + " coincide com a base (" + signer.getKey() + "). A coincidência exige validação independente.");
        }
    }

    private static void collectSigners(Map<String,String> out, android.content.pm.Signature[] signatures, String status) throws Exception {
        if (signatures == null) return;
        for (android.content.pm.Signature signature : signatures)
            if (signature != null) out.putIfAbsent(sha(signature.toByteArray()), status);
    }

    static String hex(byte[] b) { StringBuilder s=new StringBuilder(); for(byte x:b) s.append(String.format(Locale.ROOT,"%02x",x&255)); return s.toString(); }
    static String sha(byte[] b) throws Exception { return hex(MessageDigest.getInstance("SHA-256").digest(b)); }
    static String shaFile(File f) throws Exception { MessageDigest md=MessageDigest.getInstance("SHA-256"); try(InputStream in=new FileInputStream(f)){byte[] b=new byte[65536]; int n; while((n=in.read(b))!=-1) md.update(b,0,n);} return hex(md.digest()); }
    static byte[] readLimited(InputStream in, int max) throws IOException { if(in==null) throw new IOException("Não foi possível abrir o arquivo."); try(InputStream stream=in; ByteArrayOutputStream out=new ByteArrayOutputStream()){ byte[] b=new byte[8192]; int n; while((n=stream.read(b))!=-1){ if(out.size()+n>max) throw new IOException("Arquivo muito grande (limite de 5 MB)."); out.write(b,0,n);} return out.toByteArray();} }
}
