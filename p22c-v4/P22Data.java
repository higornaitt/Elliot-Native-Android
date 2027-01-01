package org.elliotnative.probe;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.zip.*;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** No Android dependencies: the same code runs in the CI smoke test. */
final class P22Data {
    static final String BASE = "p19-game";
    static final String LIB = "aoergame.so", SHADERS = "shaders.pack", TURNIP = "turnip.zip";
    static final String PACK = "spirv/shaders.pack", MODE = "p22b-mode.txt", INI = "aoer.ini";
    static final String INDEX = "elliot-v1.sha256";
    static final long M = 1024L * 1024, MAX = 3072*M;
    static final int ENTRIES = 8192;
    private static final String PROFILE = "profile/(?:players/[1-9][0-9]{0,5}/)?";
    private static final Pattern SAVE = Pattern.compile(PROFILE +
        "(?:save/[a-f0-9]{32}|save-backup/[0-9]{8}-[0-9]{6}-[0-9]{3}(?:-[0-9]{1,6})?)/.+");
    private static final Pattern UID = Pattern.compile(PROFILE + "account\\.uid");
    private static final Pattern CODE = Pattern.compile("(?i).*\\.(so(\\.\\d+)*|dex|apk|jar|zip|exe|dll|sh|js|bat|cmd|ps1|nup|nso|key|pem|jks|p12|pfx|keystore|bks|env)$");
    private static final Pattern SECRET = Pattern.compile("(?i)(?:credentials?|passwords?|secrets?|tokens?|private[_-]?key)(?:\\..*)?");
    private static final Map<String,String> KEYS = new LinkedHashMap<>();
    static {
        KEYS.put("PLAYER","[1-9][0-9]{0,5}");
        KEYS.put("PAD_LAYOUT","auto|nintendo|xbox");
        KEYS.put("BUTTON_ICONS","auto|nintendo|xbox|playstation|keyboard");
        KEYS.put("MENU_SHORTCUT","sticks|minus_plus|guide");
        KEYS.put("STICK_DEADZONE","[0-9]|[1-3][0-9]|40");
        KEYS.put("MENU_LANG","en|ja|fr|de|it|es|nl|pt|pt-BR|ru|zh-Hans|zh-Hant|ko|es-419|ca|gl|eu|pl|tr|uk|th|vi|id|ar|hi");
        for(String k:new String[]{"PAD_P2","JOYCON_COMBINE","MENU_TOUCHPAD","TOUCH","MOUSE_TOUCH","KEYBOARD_MOUSE"})
            KEYS.put(k,"0|1");
    }
    interface Validator { void check(File pack) throws IOException; }
    interface Source { InputStream open() throws IOException; }

    // This is a small, closed ASCII format. Properties.load would also accept escapes,
    // continuations and duplicate keys, which are not valid declarations here.
    static Map<String,String> components(InputStream in)throws IOException{
        byte[] raw=new byte[256];
        int count=0,b;
        while((b=in.read())!=-1){
            require(b<128&&count<raw.length);
            raw[count++]=(byte)b;
        }
        String text=new String(raw,0,count,StandardCharsets.US_ASCII);
        String[] lines=text.split("\\r?\\n",-1);
        Map<String,String> result=new LinkedHashMap<>();
        for(int i=0;i<lines.length;i++){
            String line=lines[i];
            if(i==lines.length-1&&line.isEmpty())break;
            int at=line.indexOf('=');
            require(at>0);
            String name=line.substring(0,at),hash=line.substring(at+1);
            require((LIB.equals(name)||SHADERS.equals(name)||TURNIP.equals(name))&&hash.matches("[a-f0-9]{64}"));
            require(result.put(name,hash)==null);
        }
        require(!result.isEmpty());
        return result;
    }
    static boolean missing(Path base,String name)throws IOException{
        require(directory(base)&&(PACK.equals(name)||LIB.equals(name)));
        if(PACK.equals(name)&&!directory(base.resolve("spirv")))return true;
        Path target=base.resolve(name);
        if(Files.notExists(target,NOFOLLOW_LINKS))return true;
        require(Files.isRegularFile(target,NOFOLLOW_LINKS));
        return false;
    }
    private static void writeStage(Path stage,long size,String expected,Source source,boolean code)throws IOException{
        MessageDigest md=P22Driver.sha();
        long bytes=0;
        byte[] buf=new byte[262144];
        try(InputStream in=source.open();FileOutputStream out=new FileOutputStream(stage.toFile())){
            require(in!=null);
            if(code)require(stage.toFile().setReadOnly());
            int n;while((n=in.read(buf))!=-1){
                require(n>0&&n<=size-bytes);
                if((bytes>>23)!=((bytes+n)>>23))P22Zip.space(stage.getParent().toFile(),size-bytes);
                out.write(buf,0,n);md.update(buf,0,n);bytes+=n;
            }
            require(bytes==size&&(expected==null||expected.equals(P22Driver.hex(md.digest()))));
            out.getFD().sync();
        }
        require(Files.size(stage)==size);
    }
    // Only automatic imports use this no-clobber path. A hard link publishes the
    // completed inode in one step and fails if another writer created the name.
    static boolean installMissing(Path base,String name,long size,String hash,Source source,Validator validate)throws IOException{
        if(!missing(base,name))return false;
        boolean code=LIB.equals(name);
        require(size>0&&size<=(code?1024*M:limit(PACK))&&hash!=null&&hash.matches("[a-f0-9]{64}"));
        P22Zip.space(base.toFile(),size);
        Path target=base.resolve(name),folder=target.getParent();
        if(!directory(folder))Files.createDirectory(folder);
        Path stage=Files.createTempFile(folder,".p22c-personal-",".part");
        try{
            writeStage(stage,size,hash,source,code);
            validate.check(stage.toFile());
            if(!code)stage.toFile().setLastModified(Math.max(System.currentTimeMillis(),folder.toFile().lastModified()+1000));
            try{Files.createLink(target,stage);}
            catch(FileAlreadyExistsException occupied){return false;}
            return true;
        }finally{Files.deleteIfExists(stage);}
    }
    // SAF can return pipes with no size. Measure those without creating a second pack.
    static boolean installPack(Path base,long estimate,Source source,Validator validate)throws IOException{
        require(directory(base)&&estimate<=limit(PACK));
        Path finalPack=base.resolve(PACK),folder=finalPack.getParent();
        if(!directory(folder)){
            P22Zip.space(base.toFile(),Math.max(0,estimate));
            Files.createDirectory(folder);
        }
        boolean present=Files.exists(finalPack,NOFOLLOW_LINKS);
        if(present)require(Files.isRegularFile(finalPack,NOFOLLOW_LINKS));
        String expected=null;
        if(estimate<=0||present&&Files.size(finalPack)==estimate){
            byte[] buf=new byte[262144];
            MessageDigest md=P22Driver.sha();long bytes=0;
            try(InputStream in=source.open()){
                require(in!=null);
                int n;while((n=in.read(buf))!=-1){
                    bytes+=n;require(bytes<=2048*M);md.update(buf,0,n);
                }
            }
            require(bytes>0&&(estimate<=0||bytes==estimate));
            expected=P22Driver.hex(md.digest());estimate=bytes;
            if(present&&Files.size(finalPack)==bytes&&expected.equals(P22Driver.digest(finalPack.toFile()))){
                validate.check(finalPack.toFile());return false;
            }
        }
        P22Zip.space(base.toFile(),estimate);
        Path stage=Files.createTempFile(folder,".p22c-pack-",".part");
        try{
            writeStage(stage,estimate,expected,source,false);
            validate.check(stage.toFile());
            Files.move(stage,finalPack,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
            finalPack.toFile().setLastModified(Math.max(System.currentTimeMillis(),folder.toFile().lastModified()+1000));
            return true;
        }finally{Files.deleteIfExists(stage);}
    }
    static final class Summary {
        int saves, history, files; long bytes; boolean pack;
        boolean emptySave(){return saves==0;}
        String label(){return (emptySave()?"ATENCAO: SEM SAVES ATUAIS com dados. Este ZIP nao garante progresso.\n":"")+
            "Arquivos de save com dados: "+saves+" | historico: "+history+
            " | pack: "+(pack?"sim":"nao")+" | total: "+files+" ("+bytes/1024+" KiB)";}
    }
    static void require(boolean ok) throws IOException {
        if(!ok)throw new IOException("Formato, limite ou integridade invalida");
    }
    static long limit(String name) throws IOException {
        require(name.length()<=420 && !name.contains("\\") && !name.contains(":"));
        String[] parts=name.split("/",-1);
        require(parts.length<=24);
        for(String p:parts)require(!p.isEmpty() && p.length()<=160 && !p.equals(".") && !p.equals("..") &&
            !p.endsWith(".") && !p.endsWith(" ") && !p.matches("(?s).*\\p{Cntrl}.*") &&
            !CODE.matcher(p).matches() && !SECRET.matcher(p).matches());
        if(PACK.equals(name))return 2048*M;
        if(INI.equals(name))return 65536;
        if(MODE.equals(name))return 1;
        if(UID.matcher(name).matches())return 16;
        require(SAVE.matcher(name).matches());
        return 256*M;
    }
    private static String config(String raw) {
        TreeMap<String,String> values=new TreeMap<>();
        for(String line:raw.split("\n")){
            int pos=line.indexOf('=');
            if(pos<=0)continue;
            String k=line.substring(0,pos).trim().toUpperCase(Locale.ROOT).replaceFirst("^AOER_","");
            String v=line.substring(pos+1).trim();
            if(KEYS.containsKey(k)&&v.matches(KEYS.get(k)))values.put(k,v);
        }
        StringBuilder b=new StringBuilder();
        for(Map.Entry<String,String> e:values.entrySet())b.append(e.getKey()).append('=').append(e.getValue()).append('\n');
        return b.toString();
    }
    private static byte[] small(Path p,long max) throws IOException {
        require(Files.isRegularFile(p,NOFOLLOW_LINKS)&&Files.size(p)<=max);
        return Files.readAllBytes(p);
    }
    private static void check(Path p,String name,Validator validate) throws IOException {
        require(Files.isRegularFile(p,NOFOLLOW_LINKS) && Files.size(p)<=limit(name));
        if(name.equals(PACK))validate.check(p.toFile());
        if(name.equals(MODE))require(new String(small(p,1),StandardCharsets.US_ASCII).matches("[012]"));
        if(name.equals(INI)){
            byte[] b=small(p,65536);
            require(Arrays.equals(b,config(new String(b,StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8)));
        }
        if(UID.matcher(name).matches()){
            byte[] id=small(p,16);
            require(id.length==16 && !Arrays.equals(id,new byte[16]));
        }
    }
    private static String hex(byte[] b){
        StringBuilder out=new StringBuilder();
        for(byte v:b)out.append(Character.forDigit((v>>>4)&15,16)).append(Character.forDigit(v&15,16));
        return out.toString();
    }
    private static final class Ledger {
        final Summary totals=new Summary();
        final StringBuilder index=new StringBuilder("Elliot/org.elliotnative.p16d/1\n");
        final Set<String> seen=new HashSet<>();
        final byte[] buf=new byte[65536];
        void copy(String name,InputStream in,OutputStream out) throws IOException {
            long max=limit(name), n=0;
            require(++totals.files<=ENTRIES && seen.add(name.toLowerCase(Locale.ROOT)));
            MessageDigest md;
            try{md=MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException x){throw new IOException(x);}
            int r;
            while((r=in.read(buf))!=-1){
                n+=r; totals.bytes+=r;
                require(n<=max && totals.bytes<=MAX);
                md.update(buf,0,r);out.write(buf,0,r);
            }
            if(name.equals(PACK))totals.pack=true;
            if(SAVE.matcher(name).matches()){
                if(name.startsWith("profile/save-backup/")||name.matches("profile/players/[0-9]+/save-backup/.*"))totals.history++;
                else if(n>0)totals.saves++;
            }
            index.append(hex(md.digest())).append(' ').append(n).append(' ').append(name).append('\n');
        }
        byte[] manifest() throws IOException {
            byte[] b=index.toString().getBytes(StandardCharsets.UTF_8);
            require(totals.files>0 && b.length<=6*M);
            return b;
        }
    }
    private static boolean directory(Path p)throws IOException{
        if(Files.notExists(p,NOFOLLOW_LINKS))return false;
        require(Files.isDirectory(p,NOFOLLOW_LINKS));return true;
    }
    private static void collect(Path base,Path path,Map<String,Path> files)throws IOException{
        if(Files.notExists(path,NOFOLLOW_LINKS))return;
        String name=base.relativize(path).toString().replace(File.separatorChar,'/');
        require(!Files.isSymbolicLink(path)&&name.length()<=420&&base.relativize(path).getNameCount()<=24);
        if(Files.isDirectory(path,NOFOLLOW_LINKS)){
            try(DirectoryStream<Path> items=Files.newDirectoryStream(path)){
                for(Path item:items)collect(base,item,files);
            }
        }else{
            require(files.size()<ENTRIES && Files.isRegularFile(path,NOFOLLOW_LINKS));
            limit(name); files.put(name,path);
        }
    }
    private static void player(Path base,Path profile,Map<String,Path> files)throws IOException{
        if(!directory(profile))return;
        Path tx=profile.resolve("save-tx");
        if(directory(tx))try(DirectoryStream<Path> entries=Files.newDirectoryStream(tx)){
            for(Path entry:entries)if(!entry.getFileName().toString().equals("work"))
                throw new IOException("Transacao pendente: reabra o jogo e aguarde a recuperacao do save.");
        }
        for(String key:new String[]{"account.uid","save","save-backup"})collect(base,profile.resolve(key),files);
    }
    private static Map<String,Path> inventory(Path base,boolean includePack)throws IOException{
        require(directory(base));
        Map<String,Path> files=new TreeMap<>();
        Path profile=base.resolve("profile");
        player(base,profile,files);
        Path players=profile.resolve("players");
        if(directory(players))try(DirectoryStream<Path> entries=Files.newDirectoryStream(players)){
            for(Path p:entries)if(p.getFileName().toString().matches("[1-9][0-9]{0,5}"))player(base,p,files);
        }
        if(includePack&&directory(base.resolve("spirv")))collect(base,base.resolve(PACK),files);
        collect(base,base.resolve(INI),files);
        collect(base,base.resolve(MODE),files);
        return files;
    }
    static boolean hasSave(Path base)throws IOException{
        for(Map.Entry<String,Path> e:inventory(base,false).entrySet())
            if(e.getKey().matches(PROFILE+"save/.+")&&Files.size(e.getValue())>0)return true;
        return false;
    }
    static Summary exportZip(Path base,OutputStream sink,Validator validate)throws IOException{
        return exportZip(base,sink,validate,true);
    }
    static Summary exportZip(Path base,OutputStream sink,Validator validate,boolean includePack)throws IOException{
        Map<String,Path> files=inventory(base,includePack);
        Ledger ledger=new Ledger();
        try(ZipOutputStream zip=new ZipOutputStream(new BufferedOutputStream(sink))){
            zip.setLevel(1);
            for(Map.Entry<String,Path> e:files.entrySet()){
                String name=e.getKey(); Path file=e.getValue();
                byte[] cfg=null;
                if(INI.equals(name)){
                    cfg=config(new String(small(file,M),StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
                    if(cfg.length==0)continue;
                }else check(file,name,validate);
                zip.putNextEntry(new ZipEntry(name));
                try(InputStream in=cfg==null?Files.newInputStream(file):new ByteArrayInputStream(cfg)){
                    ledger.copy(name,in,zip);
                }
                zip.closeEntry();
            }
            if(!files.containsKey(MODE)){
                zip.putNextEntry(new ZipEntry(MODE));
                ledger.copy(MODE,new ByteArrayInputStream(new byte[]{'0'}),zip);zip.closeEntry();
            }
            zip.putNextEntry(new ZipEntry(INDEX));zip.write(ledger.manifest());zip.closeEntry();
        }
        return ledger.totals;
    }
    // Always restore into an unpublished, empty sibling. No caller-controlled target paths.
    static Summary restoreZip(Path stage,InputStream source,Validator validate)throws IOException{
        return restoreZip(stage,source,-1,validate);
    }
    static Summary restoreZip(Path stage,InputStream source,long estimate,Validator validate)throws IOException{
        require(directory(stage));
        try(DirectoryStream<Path> entries=Files.newDirectoryStream(stage)){require(!entries.iterator().hasNext());}
        Ledger ledger=new Ledger();
        try(P22Zip archive=P22Zip.open(source,stage.getParent(),estimate,false)){
            P22Zip.space(stage.toFile(),archive.expanded+8192L*archive.count());
            archive.read((name,bytes,zip)->{
                if(name.equals(INDEX)){
                    byte[] expected=ledger.manifest();
                    require(bytes==expected.length);
                    byte[] actual=new byte[expected.length];
                    new DataInputStream(zip).readFully(actual);
                    require(zip.read()==-1 && MessageDigest.isEqual(expected,actual));
                    require(ledger.seen.contains(MODE));
                    return;
                }
                require(bytes<=limit(name)&&ledger.totals.files<ENTRIES);
                P22Zip.space(stage.toFile(),bytes);
                Path file=stage.resolve(name).normalize();
                require(file.startsWith(stage) && !Files.exists(file,NOFOLLOW_LINKS));
                Files.createDirectories(file.getParent());
                try(OutputStream out=Files.newOutputStream(file,StandardOpenOption.CREATE_NEW)){
                    ledger.copy(name,zip,out);
                }
                check(file,name,validate);
            });
        }
        return ledger.totals;
    }
    private P22Data(){}
}
