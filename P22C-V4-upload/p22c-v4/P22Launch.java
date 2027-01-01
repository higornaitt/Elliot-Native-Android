package org.elliotnative.probe;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import java.io.*;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;

/** The launcher owns preferences. Game processes receive only the selected slot and driver names. */
public final class P22Launch extends Application {
    private static final int FIRST=330, SECOND=331, COLLISION=Activity.RESULT_FIRST_USER+97;
    private static final String TRACE="P22C4-startup.log";
    private static int worker,code=99;
    private static String details="P22C4 early rc=99 helper=0\n";
    private static boolean consumed;
    private static native int reserve();
    private static native String report();

    // Public Android lifecycle hook, still AFTER zygote, bionic, ART and class loading.
    public static final class Factory extends android.app.AppComponentFactory {
        @Override public Application instantiateApplication(ClassLoader cl,String name)
                throws InstantiationException,IllegalAccessException,ClassNotFoundException {
            if("org.elliotnative.p16d:play4a".equals(Application.getProcessName()))early(1,"factory");
            return super.instantiateApplication(cl,name);
        }
    }
    @Override protected void attachBaseContext(Context base){
        super.attachBaseContext(base);
        if(worker!=0)return;
        String process=Application.getProcessName();
        if("org.elliotnative.p16d:play4a".equals(process))early(1,"attach_fallback");
        else if("org.elliotnative.p16d:play4b".equals(process))early(2,"attach_control");
        else return;
    }
    private static void early(int target,String phase){
        if(worker!=0)return;
        worker=target;
        long t=SystemClock.elapsedRealtimeNanos();
        try{
            System.loadLibrary("p22early");
            int result=reserve();
            details=report();
            code=result;
        }catch(LinkageError|RuntimeException ex){code=99;}
        details="P22C4 process pid="+android.os.Process.myPid()+" stage="+phase+" elapsed_us="+
            ((SystemClock.elapsedRealtimeNanos()-t)/1000)+"\n"+details;
    }
    // Public, zero-argument, explicit components; neither activity has an intent filter.
    public static final class First extends BootActivity {}
    public static final class Second extends BootActivity {}
    static boolean player(BootActivity a){return a instanceof First||a instanceof Second;}

    private static File file(BootActivity a){return new File(a.dir,TRACE);}
    static String trace(BootActivity a){
        File f=file(a);
        if(!f.isFile()||f.length()>16384)return "";
        try{
            StringBuilder text=new StringBuilder();
            for(String s:Files.readAllLines(f.toPath(),StandardCharsets.US_ASCII))
                if(s.matches("P22C4 [A-Za-z0-9_= .-]{1,300}"))text.append(s).append('\n');
            return text.toString();
        }catch(IOException ex){return "";}
    }
    private static void write(BootActivity a,String text,boolean append)throws IOException{
        File f=file(a);
        if(Files.isSymbolicLink(f.toPath())||(append&&f.length()>15000))throw new IOException();
        try(FileOutputStream out=new FileOutputStream(f,append)){
            out.write(text.getBytes(StandardCharsets.US_ASCII));
        }
    }
    static void stage(BootActivity a,String name){
        try{write(a,"P22C4 stage "+name+" uptime_ms="+SystemClock.uptimeMillis()+"\n",true);}
        catch(IOException ignored){}
    }
    static boolean current(BootActivity a){
        if(!a.log.isFile()||Files.isSymbolicLink(a.log.toPath()))return false;
        String[] lines=trace(a).split("\n",3);
        if(lines.length<2||!lines[0].matches("P22C4 start version=1003 sid=[1-9][0-9]{0,18} pid=[0-9]+")||
           !lines[1].matches("P22C4 process pid=[1-9][0-9]* stage=[a-z_]+ elapsed_us=[0-9]+"))return false;
        String expected="P22C4 jni sid="+lines[0].split(" sid=")[1].split(" ")[0]+" "+
            lines[1].split(" ")[2]+"\n";
        try(RandomAccessFile f=new RandomAccessFile(a.log,"r")){
            if(f.length()<expected.length())return false;
            byte[] bytes=new byte[expected.length()];f.readFully(bytes);
            return expected.equals(new String(bytes,StandardCharsets.US_ASCII));
        }catch(IOException e){return false;}
    }
    // AtomicBoolean in P22Menu is process-local; this nonblocking lease also covers process recreation.
    static final class Session {
        private RandomAccessFile handle;
        private FileLock lease;
        private Uri pending;
        private int request;
        long sid;
        boolean control;
        boolean lock(BootActivity a){
            if(lease!=null&&lease.isValid())return true;
            try{
                handle=new RandomAccessFile(new File(a.getFilesDir(),"p22c-v3-session.lock"),"rw");
                lease=handle.getChannel().tryLock();
                if(lease!=null)return true;
            }catch(IOException|RuntimeException ignored){}
            unlock();return false;
        }
        void unlock(){
            try{if(lease!=null)lease.release();}catch(IOException ignored){}
            try{if(handle!=null)handle.close();}catch(IOException ignored){}
            handle=null;lease=null;
        }
        void begin(BootActivity a,Uri uri){
            if(request!=0||P22Menu.blocked()||!lock(a)){a.finish();return;}
            if(uri==null||!"content".equals(uri.getScheme())||!P22Driver.valid(a.driver)){
                a.busy=false;a.refresh("Escolha um NUP local e um driver valido.");return;
            }
            sid=SystemClock.elapsedRealtimeNanos();
            try{write(a,"P22C4 start version=1003 sid="+sid+" pid="+android.os.Process.myPid()+"\n",false);}
            catch(IOException ex){a.busy=false;a.refresh("Nao foi possivel iniciar o diagnostico.");return;}
            pending=uri;
            launch(a,control?SECOND:FIRST);
        }
        private void launch(BootActivity a,int next){
            request=next;a.busy=true;
            a.refresh(next==FIRST?"Reserva antes do attach...":"Controle V3: reserva no attach...");
            Intent i=new Intent(a,next==FIRST?First.class:Second.class);
            i.setData(pending).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            i.putExtra("slot",a.dir.getName());
            i.putExtra("sid",sid);
            i.putExtra("driverFolder",a.driver.getParentFile().getName());
            i.putExtra("library",a.driver.getName());
            unlock();
            try{a.startActivityForResult(i,next);}
            catch(RuntimeException ex){
                pending=null;request=0;
                if(!lock(a)){a.finish();return;}
                a.busy=false;a.refresh("Processo indisponivel. Dados anteriores mantidos.");
            }
        }
        boolean result(BootActivity a,int r,int status){
            if(r!=FIRST&&r!=SECOND)return false;
            if(r!=request||a.isFinishing()||a.isDestroyed())return true;
            request=0;
            // No automatic second process. Compare phases only by explicit user choice.
            pending=null;
            resume(a,status,0);return true;
        }
        private void resume(BootActivity a,int status,int wait){
            if(a.isDestroyed()||a.isFinishing())return;
            if(!lock(a)){
                if(wait<10)a.handler.postDelayed(()->resume(a,status,wait+1),100);
                else a.finish();
                return;
            }
            a.busy=false;
            a.refresh((status==COLLISION?"Janela fixa ocupada. A biblioteca atual nao pode usar outra base. Nao limpe os dados.":
                "Processo do jogo encerrado.")+" Exporte o diagnostico antes de repetir.\n"+trace(a));
        }
    }
    static void enter(BootActivity a,Bundle saved){
        int target=a instanceof First?1:2;
        if(worker!=target||consumed||saved!=null||!a.session.lock(a)){a.finish();return;}
        consumed=true;
        try{
            Intent i=a.getIntent();
            a.session.sid=i.getLongExtra("sid",0);
            if(a.session.sid<=0)throw new IOException();
            String slot=i.getStringExtra("slot");
            if(!P22Data.BASE.equals(slot)&&(slot==null||!slot.matches("p22c-slot-[a-f0-9]{32}")))throw new IOException();
            a.dir=new File(a.getFilesDir(),slot);
            if(!Files.isDirectory(a.dir.toPath(),LinkOption.NOFOLLOW_LINKS))throw new IOException();
            a.log=new File(a.dir,"P22C4-graphics.log");a.importLog=new File(a.dir,"P22C-import.log");
            if(!trace(a).startsWith("P22C4 start version=1003 sid="+a.session.sid+" "))throw new IOException();
            write(a,details,true);
            if(code!=0){
                if(code==97)a.setResult(COLLISION);
                a.session.unlock();a.finish();return;
            }
            String parent=i.getStringExtra("driverFolder"),library=i.getStringExtra("library");
            if(parent==null||parent.contains("/")||!P22Driver.primary(library))throw new IOException();
            File folder=new File(a.getFilesDir(),parent);
            if(!P22Driver.folder(folder))throw new IOException();
            a.driver=new File(folder,library);
            Uri uri=i.getData();
            if(uri==null||!"content".equals(uri.getScheme())||!P22Driver.valid(a.driver))throw new IOException();
            stage(a,"player_ready");
            a.showGame(uri);
        }catch(IOException|RuntimeException ex){
            if(a.log!=null)stage(a,"player_failed");
            a.finish();
        }
    }
}
