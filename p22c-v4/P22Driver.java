package org.elliotnative.probe;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.security.*;
import java.util.*;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static org.elliotnative.probe.P22Data.require;

/** Pure Java; no dlopen, no probing arbitrary folders. Trust comes from the authorized ZIP. */
final class P22Driver {
    static final String MARK="import.ok";
    static final String UPGRADE="p22c-v2.ok";
    static final long MAX=256*P22Zip.MB;
    interface Meta {String read(byte[] json)throws IOException;}
    static final class Result {
        final File file; final boolean reused;
        Result(File f,boolean same){file=f;reused=same;}
    }
    static boolean primary(String name){
        return name!=null&&name.length()<=120&&name.matches("(?:libvulkan[A-Za-z0-9_.+-]*|vulkan\\.ad[0-9][0-9xX]{3})\\.so");
    }
    static boolean folder(File d){
        return d!=null&&d.getName().matches("p19b-turnip-[0-9]{1,20}|turnip-[0-9]{1,20}\\.dir")&&
            Files.isDirectory(d.toPath(),NOFOLLOW_LINKS);
    }
    private static void elf(byte[] h)throws IOException{
        require(h.length==64&&h[0]==127&&h[1]=='E'&&h[2]=='L'&&h[3]=='F'&&h[4]==2&&h[5]==1&&h[6]==1&&
            h[16]==3&&h[17]==0&&(h[18]&255)==183&&h[19]==0);
    }
    private static void library(File f)throws IOException{
        require(f.getName().length()<=120&&f.getName().matches("[A-Za-z0-9_.+-]+\\.so")&&
            Files.isRegularFile(f.toPath(),NOFOLLOW_LINKS)&&f.length()>=64&&f.length()<=MAX);
        byte[] h=new byte[64];
        try(DataInputStream in=new DataInputStream(new FileInputStream(f))){in.readFully(h);}
        elf(h);
    }
    static boolean valid(File f){
        try{if(f==null||!primary(f.getName()))return false;library(f);return true;}
        catch(IOException|RuntimeException ex){return false;}
    }
    static MessageDigest sha()throws IOException{
        try{return MessageDigest.getInstance("SHA-256");}
        catch(NoSuchAlgorithmException ex){throw new IOException(ex);}
    }
    static String hex(byte[] b){
        StringBuilder text=new StringBuilder();
        for(byte v:b)text.append(Character.forDigit((v>>>4)&15,16)).append(Character.forDigit(v&15,16));
        return text.toString();
    }
    static String digest(File f)throws IOException{
        MessageDigest md=sha();
        try(InputStream in=new BufferedInputStream(new FileInputStream(f))){
            byte[] buf=new byte[131072];int n;
            while((n=in.read(buf))!=-1)md.update(buf,0,n);
        }
        return hex(md.digest());
    }
    private static boolean readOnly(File f)throws IOException{
        try{
            Set<PosixFilePermission> bits=Files.getPosixFilePermissions(f.toPath(),NOFOLLOW_LINKS);
            return !bits.contains(PosixFilePermission.OWNER_WRITE)&&!bits.contains(PosixFilePermission.GROUP_WRITE)
                &&!bits.contains(PosixFilePermission.OTHERS_WRITE);
        }catch(UnsupportedOperationException unavailable){return !f.canWrite();}
    }
    private static SortedMap<String,String> files(File dir,boolean hash)throws IOException{
        require(folder(dir));
        File[] list=dir.listFiles();
        require(list!=null&&list.length<=131);
        long bytes=0;
        SortedMap<String,String> libs=new TreeMap<>();
        for(File f:list){
            String name=f.getName();
            require(Files.isRegularFile(f.toPath(),NOFOLLOW_LINKS));
            if(name.equals(MARK)||name.equals(UPGRADE)){require(f.length()<=512);continue;}
            if(name.equals("meta.json")){require(f.length()<=65536);continue;}
            library(f);
            bytes+=f.length();require(bytes<=MAX&&libs.size()<128&&readOnly(f));
            libs.put(name,hash?digest(f):"");
        }
        return libs;
    }
    private static String binding(String name,SortedMap<String,String> libs)throws IOException{
        require(primary(name)&&libs.containsKey(name));
        MessageDigest m=sha();
        for(Map.Entry<String,String> item:libs.entrySet())
            m.update((item.getKey()+":"+item.getValue()+"\n").getBytes(StandardCharsets.US_ASCII));
        return name+"\n"+hex(m.digest());
    }
    private static String contents(File f)throws IOException{
        require(Files.isRegularFile(f.toPath(),NOFOLLOW_LINKS)&&f.length()<=512);
        return new String(Files.readAllBytes(f.toPath()),StandardCharsets.US_ASCII);
    }
    static File selected(File dir,boolean verify)throws IOException{
        File ok=new File(dir,MARK),upgrade=new File(dir,UPGRADE);
        require(folder(dir));
        String marker=contents(ok);
        if(Files.exists(upgrade.toPath(),NOFOLLOW_LINKS)){
            require(marker.isEmpty());
            marker=contents(upgrade);
        }
        SortedMap<String,String> libs=files(dir,verify);
        String entry=null;
        if(marker.isEmpty()){
            // Only the old, explicitly completed P22C format. Never infer the Adreno name.
            require(!Files.exists(upgrade.toPath(),NOFOLLOW_LINKS));
            for(String n:libs.keySet())if(primary(n)&&n.startsWith("libvulkan")){
                require(entry==null);entry=n;
            }
        }else{
            String[] lines=marker.split("\n",-1);
            require(lines.length==2&&lines[1].matches("[0-9a-f]{64}"));
            entry=lines[0];
            if(verify)require(marker.equals(binding(entry,libs)));
        }
        require(primary(entry)&&libs.containsKey(entry));
        return new File(dir,entry);
    }
    static void verify(File chosen)throws IOException{
        require(chosen!=null&&chosen.equals(selected(chosen.getParentFile(),true)));
    }
    private static void writeMark(Path file,String mark)throws IOException{
        // Publish a fully written marker only. An empty import.ok denotes legacy P22C.
        Path tmp=Files.createTempFile(file.getParent(),".p22c-marker-",".part");
        try{
            try(FileOutputStream out=new FileOutputStream(tmp.toFile())){
                out.write(mark.getBytes(StandardCharsets.US_ASCII));out.getFD().sync();
            }
            Files.move(tmp,file);
        }finally{Files.deleteIfExists(tmp);}
    }
    static Result install(File root,P22Zip archive,Meta meta,boolean migrateOnly)throws IOException{
        SortedMap<String,String> expected=new TreeMap<>();
        String[] main={null};byte[] buffer=new byte[131072];
        archive.read((name,length,in)->{
            if(name.equals("meta.json")){
                require(main[0]==null&&length<=65536);
                byte[] b=new byte[(int)length];new DataInputStream(in).readFully(b);
                main[0]=meta.read(b);require(primary(main[0]));return;
            }
            if(!name.endsWith(".so")){while(in.read(buffer)!=-1){}return;}
            require(length>=64);
            byte[] h=new byte[64];new DataInputStream(in).readFully(h);elf(h);
            MessageDigest md=sha();md.update(h);int n;
            while((n=in.read(buffer))!=-1)md.update(buffer,0,n);
            expected.put(name,hex(md.digest()));
        });
        String stamp=binding(main[0],expected);
        P22Zip.space(root,8192);
        File[] dirs=root.listFiles();
        require(dirs!=null);
        for(File dir:dirs){
            if(!folder(dir))continue;
            Path ok=dir.toPath().resolve(MARK),upgrade=dir.toPath().resolve(UPGRADE);
            boolean marked=Files.exists(ok,NOFOLLOW_LINKS);
            if(migrateOnly&&marked)continue;
            try{
                if(!files(dir,false).keySet().equals(expected.keySet())||!files(dir,true).equals(expected))continue;
                if(!marked){
                    if(Files.exists(upgrade,NOFOLLOW_LINKS))continue;
                    writeMark(ok,stamp);
                }else if(!Files.exists(upgrade,NOFOLLOW_LINKS)&&contents(ok.toFile()).isEmpty()){
                    writeMark(upgrade,stamp);
                }
                File chosen=selected(dir,false);
                if(chosen.getName().equals(main[0])&&contents((Files.exists(upgrade,NOFOLLOW_LINKS)?upgrade:ok).toFile()).equals(stamp))
                    return new Result(chosen,true);
            }catch(IOException incompatible){/* Leave previous imports in place. */}
        }
        if(migrateOnly)throw new IOException("NO_MATCH");
        P22Zip.space(root,archive.expanded+8192L*archive.count());
        Path stage=Files.createTempDirectory(root.toPath(),".p22c-driver-");
        List<Path> created=new ArrayList<>();
        try{
            archive.read((name,length,in)->{
                if(!expected.containsKey(name)){while(in.read(buffer)!=-1){}return;}
                P22Zip.space(root,length);
                Path p=stage.resolve(name);
                require(p.getParent().equals(stage));
                MessageDigest md=sha();
                try(OutputStream out=Files.newOutputStream(p,StandardOpenOption.CREATE_NEW)){
                    created.add(p);
                    require(p.toFile().setReadOnly());
                    int n;while((n=in.read(buffer))!=-1){md.update(buffer,0,n);out.write(buffer,0,n);}
                }
                require(expected.get(name).equals(hex(md.digest())));
                library(p.toFile());require(readOnly(p.toFile()));
            });
            Path ok=stage.resolve(MARK);created.add(ok);writeMark(ok,stamp);
            Path target=root.toPath().resolve("p19b-turnip-"+System.currentTimeMillis());
            require(Files.notExists(target,NOFOLLOW_LINKS));
            Files.move(stage,target,StandardCopyOption.ATOMIC_MOVE);
            return new Result(new File(target.toFile(),main[0]),false);
        }finally{
            if(Files.isDirectory(stage,NOFOLLOW_LINKS)){
                for(Path p:created)Files.deleteIfExists(p);
                Files.deleteIfExists(stage);
            }
        }
    }
    private P22Driver(){}
}
