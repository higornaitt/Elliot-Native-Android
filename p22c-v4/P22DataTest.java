package org.elliotnative.probe;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/** Synthetic fixtures or an explicitly opted-in ZIP. Never loads native code or enters the APK. */
public final class P22DataTest {
    private static final P22Data.Validator TEST_PACK = f ->
        P22Data.require(Arrays.equals(Files.readAllBytes(f.toPath()),new byte[]{7,3,2,3}));
    private static void check(boolean condition){
        if(!condition)throw new AssertionError("P22C regression");
    }
    private static void file(Path base,String path,byte... data)throws IOException{
        Path f=base.resolve(path);
        Files.createDirectories(f.getParent());
        Files.write(f,data,StandardOpenOption.CREATE_NEW);
    }
    private static byte[] export(Path base)throws IOException{
        ByteArrayOutputStream b=new ByteArrayOutputStream();
        P22Data.exportZip(base,b,TEST_PACK);
        return b.toByteArray();
    }
    private interface Op{void run() throws IOException;}
    private static void fails(Op op)throws IOException{
        try{op.run();}catch(IOException expected){return;}
        throw new AssertionError("invalid data accepted");
    }
    private static byte[] invalid(String name,String text)throws IOException{
        ByteArrayOutputStream b=new ByteArrayOutputStream();
        try(ZipOutputStream z=new ZipOutputStream(b)){
            z.putNextEntry(new ZipEntry(name));
            z.write(text.getBytes(StandardCharsets.UTF_8));z.closeEntry();
            z.putNextEntry(new ZipEntry(P22Data.INDEX));
            z.write(0);z.closeEntry();
        }
        return b.toByteArray();
    }
    private static void brokenBackups(Path root,byte[] data)throws IOException{
        int end=data.length-22;
        int central=java.nio.ByteBuffer.wrap(data).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt(end+16);
        check(central>0&&central<end);
        byte[] badDirectory=data.clone();badDirectory[central]^=1;
        byte[] mismatch=data.clone();mismatch[central+46]^=1;
        for(byte[] bad:new byte[][]{Arrays.copyOf(data,central),Arrays.copyOf(data,end),
                Arrays.copyOf(data,data.length-1),badDirectory,mismatch}){
            Path stage=Files.createTempDirectory(root,"incomplete");
            fails(()->P22Data.restoreZip(stage,new ByteArrayInputStream(bad),TEST_PACK));
            try(DirectoryStream<Path> children=Files.newDirectoryStream(stage)){
                check(!children.iterator().hasNext());
            }
        }
        Path disk=root.resolve("seekable.zip");
        Files.write(disk,data,StandardOpenOption.CREATE_NEW);
        try(FileInputStream in=new FileInputStream(disk.toFile())){
            check(P22Data.restoreZip(Files.createTempDirectory(root,"direct"),in,data.length,TEST_PACK).saves==2);
        }
    }
    private static void packs(Path root)throws IOException{
        P22Zip.checkFree(P22Zip.RESERVE+42,42);
        fails(()->P22Zip.checkFree(P22Zip.RESERVE+41,42));
        fails(()->P22Zip.checkFree(0,0));
        fails(()->P22Zip.checkFree(Long.MAX_VALUE,Long.MAX_VALUE));
        Path dir=Files.createDirectory(root.resolve("packs"));
        P22Data.Source source=()->new ByteArrayInputStream(new byte[]{7,3,2,3});
        check(P22Data.installPack(dir,-1,source,TEST_PACK));
        check(!P22Data.installPack(dir,4,source,TEST_PACK));
        fails(()->P22Data.installPack(dir,5,source,TEST_PACK));
        fails(()->P22Data.installPack(dir,4,()->new ByteArrayInputStream(new byte[4]),TEST_PACK));
        TEST_PACK.check(dir.resolve(P22Data.PACK).toFile());
    }
    private static byte[] header(){
        byte[] b=new byte[64];
        b[0]=127;b[1]='E';b[2]='L';b[3]='F';b[4]=2;b[5]=1;b[6]=1;b[16]=3;b[18]=(byte)183;
        return b;
    }
    private static byte[] fixture(String name,byte[] data,boolean metadata)throws IOException{
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        try(ZipOutputStream zip=new ZipOutputStream(out)){
            zip.putNextEntry(new ZipEntry(name));zip.write(data);zip.closeEntry();
            zip.putNextEntry(new ZipEntry("libhelper.so"));zip.write(header());zip.closeEntry();
            if(metadata){
                zip.putNextEntry(new ZipEntry("meta.json"));
                zip.write(("{\"libraryName\":\""+name+"\"}").getBytes(StandardCharsets.UTF_8));zip.closeEntry();
            }
        }
        return out.toByteArray();
    }
    private static P22Driver.Result install(Path root,byte[] zip,String name,boolean migrate)throws IOException{
        try(P22Zip archive=P22Zip.open(new ByteArrayInputStream(zip),root,zip.length,true)){
            // Inject the value returned by Android's JsonReader; the JVM has no Android framework.
            return P22Driver.install(root.toFile(),archive,json->name,migrate);
        }
    }
    private static void drivers(Path root)throws IOException{
        Path dir=Files.createDirectory(root.resolve("drivers"));
        String ad="vulkan.ad0xxx.so",other="libvulkan_freedreno.so";
        check(P22Driver.primary(ad)&&P22Driver.primary("vulkan.ad0740.so")&&P22Driver.primary(other));
        for(String bad:new String[]{"../"+ad,"libhelper.so","vulkan.ad0xxx.so.bak","vulkan.ad/000.so","vulkan.ad0yyy.so"})
            check(!P22Driver.primary(bad));
        byte[] original=fixture(ad,header(),true);
        Path old=Files.createDirectory(dir.resolve("p19b-turnip-123"));
        file(old,ad,header());check(old.resolve(ad).toFile().setReadOnly());
        fails(()->P22Driver.selected(old.toFile(),false));
        fails(()->install(dir,original,ad,true)); // missing companion
        check(!Files.exists(old.resolve(P22Driver.MARK)));
        file(old,"libhelper.so",header());check(old.resolve("libhelper.so").toFile().setReadOnly());
        byte[] damaged=header();damaged[63]=1;
        fails(()->install(dir,fixture(ad,damaged,true),ad,true));
        check(!Files.exists(old.resolve(P22Driver.MARK)));
        P22Driver.Result migrated=install(dir,original,ad,true);
        check(migrated.reused&&migrated.file.equals(old.resolve(ad).toFile()));
        P22Driver.verify(migrated.file);
        check(install(dir,original,ad,false).reused);
        check(Arrays.equals(Files.readAllBytes(old.resolve(ad)),header()));
        fails(()->install(dir,fixture(ad,header(),false),ad,false));
        fails(()->install(dir,original,other,false));
        damaged[18]=62;
        fails(()->install(dir,fixture(ad,damaged,true),ad,false));
        P22Driver.Result fresh=install(dir,fixture(other,header(),true),other,false);
        check(!fresh.reused&&fresh.file.getName().equals(other));P22Driver.verify(fresh.file);
        check(install(dir,fixture(other,header(),true),other,false).reused);
        Path legacy=Files.createDirectory(dir.resolve("p19b-turnip-456"));
        file(legacy,other,header());check(legacy.resolve(other).toFile().setReadOnly());
        file(legacy,P22Driver.MARK);
        P22Driver.verify(legacy.resolve(other).toFile());
    }
    private static void personal(Path root)throws IOException{
        Path base=Files.createTempDirectory(root,"personal");
        byte[] pack={7,3,2,3};
        String hash=P22Driver.hex(P22Driver.sha().digest(pack));
        String entry="shaders.pack="+hash+"\n";
        String all="turnip.zip="+hash+"\n"+entry+"aoergame.so="+hash+"\n";
        check(P22Data.components(new ByteArrayInputStream(all.getBytes(StandardCharsets.US_ASCII))).size()==3);
        for(String bad:new String[]{"",entry+entry,"game.nup="+hash,"../"+entry,"shaders.pack=00",all+"x"}){
            fails(()->P22Data.components(new ByteArrayInputStream(bad.getBytes(StandardCharsets.US_ASCII))));
        }
        P22Data.Source source=()->new ByteArrayInputStream(pack);
        fails(()->P22Data.installMissing(base,P22Data.PACK,4,"0".repeat(64),source,TEST_PACK));
        check(P22Data.missing(base,P22Data.PACK));
        check(P22Data.installMissing(base,P22Data.PACK,4,hash,source,TEST_PACK));
        check(!P22Data.installMissing(base,P22Data.PACK,4,hash,()->{throw new AssertionError();},TEST_PACK));
        TEST_PACK.check(base.resolve(P22Data.PACK).toFile());
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("elliot-ci-");
        if(args.length!=0){
            check(args.length==2);
            String name=Files.readString(Path.of(args[1]),StandardCharsets.US_ASCII);
            File file=new File(args[0]);
            try(FileInputStream in=new FileInputStream(file);P22Zip archive=P22Zip.open(in,root,file.length(),true)){
                P22Driver.Result result=P22Driver.install(root.toFile(),archive,json->name,false);
                check(result.file.getName().equals(name));P22Driver.verify(result.file);
            }
            System.out.println("P22C V2 bundled archive: PASS (no native execution)");
            return;
        }
        packs(root);drivers(root);personal(root);
        Path src=Files.createDirectory(root.resolve("original"));
        Path dest=Files.createDirectory(root.resolve("new"));
        String save="profile/save/00000000000000000000000000000001/slot/part.dat";
        String second="profile/players/2/save/00000000000000000000000000000002/game.sav";
        String history="profile/save-backup/20270101-000000-001/slot/prev";
        byte[] uid=new byte[16];uid[0]=1;
        file(src,"profile/account.uid",uid);
        file(src,save,new byte[]{5,4,3});
        file(src,second,new byte[]{6,5,4});
        file(src,history,new byte[]{1});
        file(src,"profile/save-tx/work/private",new byte[]{8});
        file(src,"profile/cache/other",new byte[]{9});
        file(src,"aoergame.so",new byte[]{1});
        file(src,P22Data.PACK,new byte[]{7,3,2,3});
        file(src,P22Data.MODE,new byte[]{'2'});
        file(src,P22Data.INI,"[input]\nAOER_PAD_LAYOUT=xbox\nDSU_SERVER=ignored\nPLAYER=2\nGAME_DIR=ignored\n".getBytes(StandardCharsets.UTF_8));
        byte[] archive=export(src);
        ByteArrayOutputStream light=new ByteArrayOutputStream();
        check(!P22Data.exportZip(src,light,TEST_PACK,false).pack);
        Path lite=Files.createTempDirectory(root,"lite");
        P22Data.Summary restored=P22Data.restoreZip(lite,new ByteArrayInputStream(light.toByteArray()),TEST_PACK);
        check(restored.saves==2&&restored.history==1&&!restored.pack&&!Files.exists(lite.resolve(P22Data.PACK)));
        check(P22Data.hasSave(src));
        brokenBackups(root,archive);
        Path empty=Files.createDirectory(root.resolve("empty"));
        file(empty,save);file(empty,history+"/save/previous",new byte[]{1});
        check(!P22Data.hasSave(empty));
        P22Data.Summary none=P22Data.restoreZip(Files.createTempDirectory(root,"nosaves"),
            new ByteArrayInputStream(export(empty)),TEST_PACK);
        check(none.emptySave()&&none.history==1&&none.label().contains("SEM SAVES"));
        P22Data.Summary s=P22Data.restoreZip(dest,new ByteArrayInputStream(archive),TEST_PACK);
        check(s.saves==2 && s.history==1 && s.pack);
        for(String item:new String[]{save,second,history,"profile/account.uid",P22Data.PACK,P22Data.MODE})
            check(Files.mismatch(src.resolve(item),dest.resolve(item))==-1);
        check("PAD_LAYOUT=xbox\nPLAYER=2\n".equals(Files.readString(dest.resolve(P22Data.INI))));
        check(!Files.exists(dest.resolve("profile/save-tx"))&&!Files.exists(dest.resolve("profile/cache")));
        check(!Files.exists(dest.resolve("aoergame.so")));
        fails(()->P22Data.restoreZip(dest,new ByteArrayInputStream(archive),TEST_PACK));
        for(String path:new String[]{"../escaped","profile/../escaped",save+"/../../../../escaped",
                "/outside","driver.so",save+".so",P22Data.MODE,P22Data.INI,P22Data.PACK}){
            Path stage=Files.createTempDirectory(root,"trial");
            byte[] bad=invalid(path,path.equals(P22Data.MODE)?"0":"invalid");
            fails(()->P22Data.restoreZip(stage,new ByteArrayInputStream(bad),TEST_PACK));
            check(!Files.exists(root.resolve("escaped")));
        }
        fails(()->P22Data.restoreZip(Files.createTempDirectory(root,"short"),
            new ByteArrayInputStream(archive,0,archive.length/3),TEST_PACK));
        file(src,"profile/save-tx/ready-0000000001/data",new byte[]{1});
        fails(()->export(src));
        check(Arrays.equals(Files.readAllBytes(src.resolve(save)),new byte[]{5,4,3}));
        System.out.println("P22C V4 backup +/- pack, manifest, no overwrite, space and driver: PASS (JVM synthetic)");
    }
}
