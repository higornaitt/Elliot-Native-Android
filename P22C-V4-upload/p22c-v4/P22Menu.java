package org.elliotnative.probe;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import android.util.JsonReader;
import android.util.JsonToken;
import android.widget.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** File operations belong to the boot menu, never to the native gameplay thread. */
final class P22Menu {
    private static final int BACKUP=220, RESTORE=221, OPEN=222, MIGRATE=223, BACKUP_PACK=224;
    private static final String SLOT="p22c.selected";
    private static final AtomicBoolean occupied=new AtomicBoolean();
    private static boolean slot(String s){
        return P22Data.BASE.equals(s)||s.matches("p22c-slot-[a-f0-9]{32}");
    }
    static boolean blocked(){return occupied.get();}
    // A player owns its process until exit. Menu operations share one shorter lease.
    static boolean startGame(){return occupied.compareAndSet(false,true);}
    static boolean beginCopy(BootActivity a){
        if(!ready(a)||!occupied.compareAndSet(false,true))return false;
        a.busy=true;
        return true;
    }
    static boolean endCopy(BootActivity a){
        a.busy=false;
        occupied.set(false);
        return !a.isDestroyed()&&!a.isFinishing();
    }
    static File folder(BootActivity a)throws IOException{
        File base=new File(a.getFilesDir(),P22Data.BASE);
        if(!base.exists()&&!base.mkdir())throw new IOException();
        String name=a.getPreferences(0).getString(SLOT,P22Data.BASE);
        if(name==null||!slot(name))throw new IOException();
        File selected=new File(a.getFilesDir(),name);
        if(!Files.isDirectory(selected.toPath(),LinkOption.NOFOLLOW_LINKS)||
           !Files.isDirectory(base.toPath(),LinkOption.NOFOLLOW_LINKS))throw new IOException();
        return selected;
    }
    static void scanDrivers(BootActivity a,ArrayList<File> out){
        File[] dirs=a.getFilesDir().listFiles();
        if(dirs==null)return;
        for(File d:dirs)if(P22Driver.folder(d))try{out.add(P22Driver.selected(d,false));}
            catch(IOException|RuntimeException invalid){/* Not verified; never select by filename alone. */}
    }
    static long size(BootActivity a,Uri uri){
        if(uri==null)return -1;
        try(Cursor c=a.getContentResolver().query(uri,new String[]{OpenableColumns.SIZE},null,null,null)){
            if(c!=null&&c.moveToFirst()&&!c.isNull(0))return c.getLong(0);
        }catch(RuntimeException ignored){}
        return -1;
    }
    static String library(byte[] metadata)throws IOException{
        String lib=null;Set<String> fields=new HashSet<>();
        try(JsonReader reader=new JsonReader(new InputStreamReader(new ByteArrayInputStream(metadata),
                java.nio.charset.StandardCharsets.UTF_8.newDecoder()))){
            reader.setLenient(false);reader.beginObject();
            while(reader.hasNext()){
                String name=reader.nextName();
                P22Data.require(fields.add(name));
                if("libraryName".equals(name)){
                    P22Data.require(reader.peek()==JsonToken.STRING);
                    lib=reader.nextString();
                }else reader.skipValue();
            }
            reader.endObject();P22Data.require(reader.peek()==JsonToken.END_DOCUMENT);
        }
        P22Data.require(P22Driver.primary(lib));return lib;
    }
    private static boolean ready(BootActivity a){return !a.busy&&!blocked()&&!a.isDestroyed()&&!a.isFinishing();}
    private static void toast(BootActivity a,String msg){Toast.makeText(a,msg,Toast.LENGTH_LONG).show();}
    private static void button(BootActivity a,LinearLayout l,String title,Runnable fn){
        Button b=new Button(a);b.setText(title);
        b.setOnClickListener(v->{if(ready(a))fn.run();else toast(a,"Aguarde o fim da operacao.");});
        l.addView(b,new LinearLayout.LayoutParams(0,-2,1));
    }
    static void mount(BootActivity a,LinearLayout l){
        TextView info=new TextView(a);
        info.setText("P22C V4 Personal | "+BootActivity.EXPERIMENT+" | "+label(a.dir));
        l.addView(info);
        LinearLayout files=new LinearLayout(a);
        button(a,files,"Abrir arquivo local",()->pick(a,OPEN));
        button(a,files,"Trocar perfil",()->chooseSlot(a));
        l.addView(files);
        LinearLayout backups=new LinearLayout(a);
        button(a,backups,"Criar backup",()->preview(a));
        button(a,backups,"Restaurar em novo perfil",()->new AlertDialog.Builder(a)
            .setMessage("Use apenas backups proprios da P22C. O perfil atual sera mantido. A copia pode exigir ate 3 GiB.")
            .setPositiveButton("Escolher ZIP",(d,i)->pick(a,RESTORE)).setNegativeButton("Cancelar",null).show());
        l.addView(backups);
        LinearLayout migration=new LinearLayout(a);
        button(a,migration,"Verificar driver antigo",()->new AlertDialog.Builder(a)
            .setTitle("Migrar sem apagar o original")
            .setMessage("Escolha o ZIP original de origem confiavel. A pasta antiga so sera liberada se todas as bibliotecas coincidirem. Nenhum driver sera executado agora.")
            .setPositiveButton("Comparar ZIP",(d,i)->pick(a,MIGRATE)).setNegativeButton("Cancelar",null).show());
        l.addView(migration);
    }
    private static void preview(BootActivity a){
        if(!beginCopy(a))return;
        a.refresh("Verificando saves...");
        new Thread(()->{
            boolean has=false,ok=false;
            try{has=P22Data.hasSave(a.dir.toPath());ok=true;}catch(IOException|RuntimeException ignored){}
            final boolean saved=has,valid=ok;
            a.runOnUiThread(()->{
                if(!endCopy(a))return;
                if(!valid){a.refresh("Nao foi possivel verificar os saves. Verifique transacoes pendentes.");return;}
                a.refresh(saved?"Saves encontrados.":"ATENCAO: SEM SAVES ATUAIS.");
                CheckBox shaders=new CheckBox(a);
                boolean available=new File(a.dir,P22Data.PACK).isFile();
                shaders.setText(available?"Incluir shaders.pack deste perfil":"Sem shaders.pack neste perfil");
                shaders.setEnabled(available);
                new AlertDialog.Builder(a).setTitle(saved?"Criar backup":"ATENCAO: sem saves atuais")
                    .setMessage((saved?"":"Nao ha arquivos de progresso atual com dados. O historico, se houver, nao e um save ativo. Continuar?\n")+
                        "ZIP sem senha com saves, historico, perfis e configuracoes permitidas. Guarde em local privado.")
                    .setView(shaders)
                    .setPositiveButton(saved?"Escolher destino":"Continuar sem saves",(d,i)->pick(a,shaders.isChecked()?BACKUP_PACK:BACKUP))
                    .setNegativeButton("Cancelar",null).show();
            });
        },"P22C-preview").start();
    }
    private static String label(File dir){
        return dir.getName().equals(P22Data.BASE)?"Perfil original":"Restaurado "+dir.getName().substring(10,18);
    }
    private static void chooseSlot(BootActivity a){
        File[] dirs=a.getFilesDir().listFiles(f->slot(f.getName())&&Files.isDirectory(f.toPath(),LinkOption.NOFOLLOW_LINKS));
        if(dirs==null||dirs.length==0)return;
        Arrays.sort(dirs);
        String[] labels=new String[dirs.length];
        for(int i=0;i<dirs.length;i++)labels[i]=label(dirs[i])+(dirs[i].equals(a.dir)?" (ativo)":"");
        new AlertDialog.Builder(a).setTitle("Perfis locais").setItems(labels,(d,i)->activate(a,dirs[i])).show();
    }
    private static void activate(BootActivity a,File folder){
        if(!ready(a)||!slot(folder.getName())||folder.equals(a.dir))return;
        if(!a.getPreferences(0).edit().putString(SLOT,folder.getName()).commit()){
            toast(a,"Falha ao gravar selecao do perfil.");return;
        }
        a.recreate();
    }
    // Distinct request codes preserve the opt-in even if Android recreates the menu.
    private static boolean backup(int code){return code==BACKUP||code==BACKUP_PACK;}
    private static void pick(BootActivity a,int code){
        if(!ready(a))return;
        Intent i=new Intent(backup(code)?Intent.ACTION_CREATE_DOCUMENT:Intent.ACTION_OPEN_DOCUMENT);
        i.setType(backup(code)?"application/zip":"*/*");
        i.addCategory(Intent.CATEGORY_OPENABLE);i.putExtra(Intent.EXTRA_LOCAL_ONLY,true);
        if(backup(code))i.putExtra(Intent.EXTRA_TITLE,"Elliot-P22C-"+System.currentTimeMillis()+".zip");
        else i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try{a.startActivityForResult(i,code);}catch(RuntimeException x){toast(a,"Seletor local indisponivel.");}
    }
    static boolean result(BootActivity a,int code,int status,Intent data){
        if(code<BACKUP||code>BACKUP_PACK)return false;
        if(status!=Activity.RESULT_OK||data==null||data.getData()==null||!ready(a))return true;
        Uri uri=data.getData();
        if(!"content".equals(uri.getScheme())){toast(a,"Documento nao autorizado.");return true;}
        if(code==MIGRATE)driver(a,uri,true);
        else if(code==OPEN)open(a,uri);else transfer(a,code,uri);
        return true;
    }
    private static void open(BootActivity a,Uri uri){
        String name="";
        try(Cursor c=a.getContentResolver().query(uri,new String[]{OpenableColumns.DISPLAY_NAME},null,null,null)){
            if(c!=null&&c.moveToFirst()&&!c.isNull(0))name=c.getString(0).toLowerCase(Locale.ROOT);
        }catch(RuntimeException ignored){}
        if(name.endsWith(".nup")){
            if(!a.boot.isEnabled()){toast(a,"Importe a biblioteca e selecione o driver primeiro.");return;}
            a.busy=true;a.showGame(uri);
        }else if(name.equals("aoergame.so")||name.endsWith(".pack")){
            boolean lib=name.equals("aoergame.so");
            new AlertDialog.Builder(a).setMessage(lib?"Importar a biblioteca local verificada?":"Importar e substituir o pack deste perfil?")
                .setPositiveButton("Importar",(d,i)->{
                    if(!ready(a))return;
                    a.busy=true;a.refresh("Verificando...");
                    new Thread(()->{if(lib)a.importGame(uri);else a.importShaderPack(uri);}).start();
                }).setNegativeButton("Cancelar",null).show();
        }else if(name.endsWith(".zip")){
            new AlertDialog.Builder(a).setTitle("Tipo do ZIP local")
                .setItems(new String[]{"Backup P22C proprio (novo perfil)","Turnip de origem confiavel"},(d,i)->{
                    if(i==0)transfer(a,RESTORE,uri);else confirmDriver(a,uri);
                }).show();
        }else toast(a,"Use o botao especifico para arquivos sem nome ou extensao reconhecida.");
    }
    static void confirmDriver(BootActivity a,Uri uri){
        if(uri==null||!ready(a))return;
        new AlertDialog.Builder(a).setMessage("Drivers executam codigo nativo. Importar apenas de origem autorizada e confiavel. Uma copia anterior identica sera validada e reutilizada.")
            .setPositiveButton("Importar",(d,i)->driver(a,uri,false)).setNegativeButton("Cancelar",null).show();
    }
    private static void driver(BootActivity a,Uri uri,boolean migrateOnly){
        if(!beginCopy(a))return;
        a.refresh("Conferindo bibliotecas e espaco...");
        new Thread(()->{
            String message;
            File selected=null;
            try(InputStream source=a.getContentResolver().openInputStream(uri);
                P22Zip z=P22Zip.open(source,a.getCacheDir().toPath(),size(a,uri),true)){
                P22Driver.Result r=P22Driver.install(a.getFilesDir(),z,P22Menu::library,migrateOnly);
                selected=r.file;
                message=(r.reused?"Driver anterior validado e reutilizado: ":"Turnip importado: ")+r.file.getName();
            }catch(P22Zip.Space ex){selected=null;message=ex.getMessage();}
            catch(Exception ex){
                selected=null;
                message="NO_MATCH".equals(ex.getMessage())?"Nenhuma pasta antiga identica. Nada foi substituido. Use Importar ZIP para uma nova copia.":
                    "Turnip recusado. Verifique o ZIP completo, meta.json, o nome declarado e ELF ARM64.";
            }
            final File result=selected;final String text=message;
            a.runOnUiThread(()->{
                if(!endCopy(a))return;
                if(result!=null){a.driver=result;a.saveDriver();}
                a.finishImport(text);
            });
        },"P22C-driver").start();
    }
    static void importPack(BootActivity a,Uri uri){
        // BootActivity already marked this activity busy before starting this worker.
        if(!occupied.compareAndSet(false,true))return;
        String message;
        try{
            boolean added=P22Data.installPack(a.dir.toPath(),size(a,uri),
                ()->a.getContentResolver().openInputStream(uri),a::validateShaderPack);
            message=added?"Pack verificado e importado.":"Pack identico. Copia existente mantida.";
        }catch(P22Zip.Space ex){message=ex.getMessage();}
        catch(Exception ex){message="Pack recusado ou incompleto. Nenhum pack substituido.";}
        final String text=message;
        a.runOnUiThread(()->{if(endCopy(a))a.finishImport(text);});
    }
    private static void transfer(BootActivity a,int code,Uri uri){
        if(!beginCopy(a))return;
        a.refresh(backup(code)?"Gerando ZIP...":"Verificando ZIP...");
        new Thread(()->{
            File restored=null; Path stage=null;String message;
            try{
                P22Data.Summary summary;
                if(backup(code)){
                    try(OutputStream sink=a.getContentResolver().openOutputStream(uri,"wt")){
                        if(sink==null)throw new IOException();
                        summary=P22Data.exportZip(a.dir.toPath(),sink,a::validateShaderPack,code==BACKUP_PACK);
                    }
                }else{
                    Path root=a.getFilesDir().toPath();
                    P22Zip.space(root.toFile(),0);
                    stage=Files.createTempDirectory(root,".p22c-restore-");
                    try(InputStream in=a.getContentResolver().openInputStream(uri)){
                        if(in==null)throw new IOException();
                        summary=P22Data.restoreZip(stage,in,size(a,uri),a::validateShaderPack);
                    }
                    Path target=root.resolve("p22c-slot-"+UUID.randomUUID().toString().replace("-",""));
                    if(Files.exists(target,LinkOption.NOFOLLOW_LINKS))throw new IOException();
                    restored=Files.move(stage,target,StandardCopyOption.ATOMIC_MOVE).toFile();
                    stage=null;
                }
                message=(backup(code)?"Backup concluido. ":"Novo perfil validado. ")+summary.label();
            }catch(P22Zip.Space x){
                message=x.getMessage();
            }catch(Exception x){
                message=backup(code)?"Backup nao concluido. Nao use o ZIP parcial.":"ZIP incompleto, invalido ou incompativel. Perfil anterior preservado.";
                if(x.getMessage()!=null&&x.getMessage().startsWith("Transacao pendente:"))message+=" Aguarde a recuperacao do save no jogo.";
            }finally{
                if(stage!=null)discardStage(stage);
            }
            final File selected=restored;final String text=message;
            a.runOnUiThread(()->{
                if(!endCopy(a))return;
                a.refresh(text);toast(a,text);
                if(selected!=null)new AlertDialog.Builder(a).setMessage(text+"\nAtivar "+label(selected)+"? O anterior continuara disponivel.")
                    .setPositiveButton("Ativar",(d,i)->activate(a,selected)).setNegativeButton("Manter atual",null).show();
            });
        },"P22C-local").start();
    }
    // Only the unpublished temporary directory created by this transaction.
    private static void discardStage(Path p){
        try{
            if(Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS))
                try(DirectoryStream<Path> children=Files.newDirectoryStream(p)){
                    for(Path child:children)discardStage(child);
                }
            Files.deleteIfExists(p);
        }catch(IOException ignored){}
    }
    private P22Menu(){}
}
