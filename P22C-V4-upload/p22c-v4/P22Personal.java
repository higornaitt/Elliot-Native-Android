package org.elliotnative.probe;

import android.content.res.AssetFileDescriptor;
import android.content.res.AssetManager;
import java.io.*;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.*;
import static org.elliotnative.probe.P22Data.require;

/** Optional local payload of the signed personal APK. Only the menu may import it. */
final class P22Personal {
    private static final String ROOT="p22c-v4/";
    private static final String INDEX=ROOT+"components.properties";

    // A saved choice is binding even when the driver is no longer readable.
    private static boolean unselected(BootActivity a){
        return a.driver==null&&"".equals(a.getPreferences(0).getString("driver",""));
    }

    static void prepare(BootActivity a){
        if(P22Launch.player(a)||a.busy||P22Menu.blocked()||a.isDestroyed()||a.isFinishing())return;
        final Map<String,String> plan;
        try(InputStream manifest=a.getAssets().open(INDEX)){
            plan=P22Data.components(manifest);
        }catch(FileNotFoundException absent){
            return; // A normal CI build has no local payload.
        }catch(IOException|RuntimeException bad){
            a.refresh("Manifesto local invalido. Use a importacao manual.");
            return;
        }
        try{
            if(plan.containsKey(P22Data.LIB)&&!P22Data.missing(a.lib.getParentFile().toPath(),P22Data.LIB))
                plan.remove(P22Data.LIB);
            if(plan.containsKey(P22Data.SHADERS)&&!P22Data.missing(a.dir.toPath(),P22Data.PACK))
                plan.remove(P22Data.SHADERS);
            if(plan.containsKey(P22Data.TURNIP)&&!unselected(a))plan.remove(P22Data.TURNIP);
        }catch(IOException|RuntimeException unsafe){
            a.refresh("Nao foi possivel conferir os destinos. Importacao automatica cancelada.");
            return;
        }
        if(plan.isEmpty()||!P22Menu.beginCopy(a))return;
        a.refresh("Verificando componentes locais e espaco livre...");
        new Thread(()->install(a,plan),"P22C4-personal").start();
    }

    private static InputStream asset(BootActivity a,String name)throws IOException{
        return a.getAssets().open(ROOT+name,AssetManager.ACCESS_STREAMING);
    }
    private static long length(BootActivity a,String name,long cap)throws IOException{
        long size;
        try(AssetFileDescriptor fd=a.getAssets().openFd(ROOT+name)){
            size=fd.getLength();
        }catch(IOException unavailable){
            // Compressed assets have no independent descriptor. Count with a
            // ceiling, without staging a second copy or relying on available().
            size=0;
            try(InputStream in=asset(a,name)){
                byte[] buf=new byte[131072];int n;
                while((n=in.read(buf))!=-1){
                    require(n>0&&n<=cap-size);
                    size+=n;
                }
            }
        }
        require(size>0&&size<=cap);
        return size;
    }
    private static void library(File file)throws IOException{
        byte[] h=new byte[64];
        try(DataInputStream in=new DataInputStream(new FileInputStream(file))){in.readFully(h);}
        require(h[0]==127&&h[1]=='E'&&h[2]=='L'&&h[3]=='F'&&h[4]==2&&h[5]==1&&h[6]==1&&
                h[16]==3&&h[17]==0&&(h[18]&255)==183&&h[19]==0);
    }
    private static P22Driver.Result driver(BootActivity a,String hash)throws IOException{
        long size=length(a,P22Data.TURNIP,264*P22Zip.MB);
        MessageDigest md=P22Driver.sha();
        // P22Zip consumes the whole digest stream into its bounded private spool.
        // Check those exact bytes against the manifest before driver installation.
        try(InputStream in=new DigestInputStream(asset(a,P22Data.TURNIP),md);
            P22Zip zip=P22Zip.open(in,a.getCacheDir().toPath(),size,true)){
            require(hash.equals(P22Driver.hex(md.digest())));
            return P22Driver.install(a.getFilesDir(),zip,P22Menu::library,false);
        }
    }
    private static void install(BootActivity a,Map<String,String> plan){
        StringBuilder status=new StringBuilder();
        File selection=null;
        for(Map.Entry<String,String> item:plan.entrySet()){
            String name=item.getKey(),hash=item.getValue();
            status.append(name).append(": ");
            try{
                boolean added;
                if(P22Data.LIB.equals(name)){
                    // A local manifest cannot change the library accepted by this runtime.
                    require(BootActivity.HASH.equals(hash));
                    added=P22Data.installMissing(a.lib.getParentFile().toPath(),P22Data.LIB,
                        BootActivity.SIZE,hash,()->asset(a,name),P22Personal::library);
                }else if(P22Data.SHADERS.equals(name)){
                    long size=length(a,name,P22Data.limit(P22Data.PACK));
                    added=P22Data.installMissing(a.dir.toPath(),P22Data.PACK,size,hash,
                        ()->asset(a,name),a::validateShaderPack);
                }else{
                    require(P22Data.TURNIP.equals(name));
                    ArrayList<File> choices=new ArrayList<>();
                    P22Menu.scanDrivers(a,choices);
                    if(!choices.isEmpty()){
                        status.append("ha drivers locais. Selecione o desejado no menu.\n");
                        continue;
                    }
                    P22Driver.Result result=driver(a,hash);
                    selection=result.file;
                    added=!result.reused;
                }
                status.append(added?"instalado e verificado.\n":"copia local mantida.\n");
            }catch(P22Zip.Space low){
                status.append("espaco livre insuficiente ou indisponivel.\n");
            }catch(IOException|RuntimeException invalid){
                status.append("falha de leitura, validacao ou instalacao. Use a importacao manual.\n");
            }
        }
        final File candidate=selection;
        final String message=status.toString();
        a.runOnUiThread(()->{
            if(!P22Menu.endCopy(a))return;
            if(candidate!=null&&unselected(a)){
                a.driver=candidate;
                a.saveDriver();
            }
            a.finishImport(message);
        });
    }
    private P22Personal(){}
}
