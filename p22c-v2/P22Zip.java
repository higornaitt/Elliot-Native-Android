package org.elliotnative.probe;

import java.io.*;
import java.nio.*;
import java.nio.channels.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.elliotnative.probe.P22Data.require;

/** Bounded, single-disk ZIP32 for the two local formats. No extraction by filename here. */
final class P22Zip implements AutoCloseable {
    static final long MB=1L<<20, RESERVE=64*MB;
    static final class Space extends IOException {
        Space(){super("Espaco livre insuficiente ou indisponivel. Mantidos os dados atuais.");}
    }
    static void space(File where,long bytes)throws Space{
        checkFree(where.getUsableSpace(),bytes);
    }
    static void checkFree(long free,long bytes)throws Space{
        if(bytes<0 || free<RESERVE || bytes>free-RESERVE)throw new Space();
    }
    interface Sink {void accept(String name,long bytes,InputStream data)throws IOException;}
    private static final class Item {
        String name; long length,packed,offset,crc;
        int method,flags;
    }
    private final List<Item> entries=new ArrayList<>();
    private FileChannel channel;
    private Path tmp;
    private long central, size;
    long expanded;
    int count(){return entries.size();}
    private P22Zip(){}
    static P22Zip open(InputStream source,Path scratch,long estimate,boolean driver)throws IOException{
        P22Zip z=new P22Zip();
        try{
            long cap=driver?264*MB:P22Data.MAX+64*MB;
            require(source!=null&&estimate<=cap);
            if(source instanceof FileInputStream){
                try{
                    FileChannel ch=((FileInputStream)source).getChannel();
                    if(ch.position()==0&&ch.size()>0)z.channel=ch;
                }catch(IOException|UnsupportedOperationException nonSeekable){z.channel=null;}
            }
            if(z.channel==null){
                // Pipes and compressed assets only: one bounded temporary spool, never in a profile.
                space(scratch.toFile(),estimate>0?estimate:MB);
                z.tmp=Files.createTempFile(scratch,".p22c-input-",".tmp");
                try(OutputStream out=Files.newOutputStream(z.tmp)){
                    long n=0;byte[] buf=new byte[131072];int r;
                    while((r=source.read(buf))!=-1){
                        require(r<=cap-n);
                        if((n>>20)!=((n+r)>>20))space(scratch.toFile(),MB+r);
                        out.write(buf,0,r);n+=r;
                    }
                }
                z.channel=FileChannel.open(z.tmp,StandardOpenOption.READ);
            }
            z.size=z.channel.size();
            require(z.size>=22&&z.size<=cap&&(estimate<=0||z.size==estimate));
            z.inspect(driver);
            return z;
        }catch(IOException|RuntimeException x){z.close();throw x;}
    }
    public void close()throws IOException{
        try{if(channel!=null)channel.close();}finally{if(tmp!=null)Files.deleteIfExists(tmp);}
    }
    private ByteBuffer block(long at,int n)throws IOException{
        require(at>=0&&n>=0&&at<=size-n);
        ByteBuffer b=ByteBuffer.allocate(n).order(ByteOrder.LITTLE_ENDIAN);
        channel.position(at);
        while(b.hasRemaining())require(channel.read(b)>0);
        b.flip();return b;
    }
    private static int u16(ByteBuffer b,int i){return Short.toUnsignedInt(b.getShort(i));}
    private static long u32(ByteBuffer b,int i){return Integer.toUnsignedLong(b.getInt(i));}
    private void inspect(boolean driver)throws IOException{
        int tail=(int)Math.min(size,65557);
        ByteBuffer end=block(size-tail,tail);
        int e=tail-22;
        while(e>=0&&(end.getInt(e)!=0x06054b50||e+22+u16(end,e+20)!=tail))e--;
        require(e>=0&&u16(end,e+4)==0&&u16(end,e+6)==0);
        int n=u16(end,e+10);
        require(n==u16(end,e+8)&&n>0&&n<=(driver?128:P22Data.ENTRIES+1));
        central=u32(end,e+16);
        long stop=size-tail+e, at=central, nextLocal=0;
        require(central>0&&u32(end,e+12)==stop-central&&stop-central<=24*MB);
        Set<String> seen=new HashSet<>();
        for(int k=0;k<n;k++){
            ByteBuffer h=block(at,46);
            require(h.getInt(0)==0x02014b50&&u16(h,34)==0);
            int len=u16(h,28);
            require(len>0&&len<=1680);
            Item item=new Item();item.flags=u16(h,8);item.method=u16(h,10);
            require((item.flags&~0x080e)==0&&(item.method==0||item.method==8));
            item.crc=u32(h,16);item.packed=u32(h,20);item.length=u32(h,24);item.offset=u32(h,42);
            byte[] name=block(at+46,len).array();
            item.name=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(name)).toString();
            require(seen.add(item.name.toLowerCase(Locale.ROOT))&&!item.name.endsWith("/"));
            require((u16(h,40)&0xf000)!=0xa000); // Unix symlink
            if(driver){
                require(item.name.matches("[A-Za-z0-9_.+-]{1,120}")&&!item.name.equals(".")&&!item.name.equals(".."));
                if(item.name.equals("meta.json"))require(item.length<=65536);
            }else if(k==n-1){
                require(item.name.equals(P22Data.INDEX)&&item.length<=6*MB);
            }else require(item.length<=P22Data.limit(item.name));
            expanded+=item.length;
            require(expanded<=(driver?256*MB:P22Data.MAX+6*MB));
            at+=46L+len+u16(h,30)+u16(h,32);
            require(at<=stop&&item.offset==nextLocal);
            ByteBuffer local=block(item.offset,30);
            require(local.getInt(0)==0x04034b50&&u16(local,6)==item.flags&&u16(local,8)==item.method);
            require(u16(local,26)==len&&Arrays.equals(name,block(item.offset+30,len).array()));
            nextLocal=item.offset+30L+len+u16(local,28)+item.packed;
            if((item.flags&8)==0){
                require(u32(local,14)==item.crc&&u32(local,18)==item.packed&&u32(local,22)==item.length);
            }else{
                int sig=block(nextLocal,4).getInt(0)==0x08074b50?4:0;
                ByteBuffer desc=block(nextLocal+sig,12);
                require(u32(desc,0)==item.crc&&u32(desc,4)==item.packed&&u32(desc,8)==item.length);
                nextLocal+=sig+12;
            }
            require(nextLocal<=central);
            entries.add(item);
        }
        require(at==stop&&nextLocal==central);
    }
    void read(Sink handler)throws IOException{
        channel.position(0);
        InputStream view=new FilterInputStream(Channels.newInputStream(channel)){
            public void close(){} // owned by P22Zip
        };
        try(ZipInputStream stream=new ZipInputStream(new BufferedInputStream(view))){
            for(Item item:entries){
                ZipEntry entry=stream.getNextEntry();
                require(entry!=null&&item.name.equals(entry.getName())&&entry.getMethod()==item.method);
                // Bound even an entry that lies in both headers, before any excess reaches disk.
                CRC32 crc=new CRC32();
                InputStream guarded=new FilterInputStream(stream){
                    long left=item.length;
                    public int read(byte[] b)throws IOException{return read(b,0,b.length);}
                    public int read(byte[] b,int off,int len)throws IOException{
                        int r=super.read(b,off,(int)Math.min(len,left+1));
                        if(r>0){left-=r;require(left>=0);crc.update(b,off,r);}
                        if(r==-1)require(left==0);
                        return r;
                    }
                    public int read()throws IOException{
                        int v=super.read();
                        if(v>=0){require(--left>=0);crc.update(v);}else require(left==0);
                        return v;
                    }
                };
                handler.accept(item.name,item.length,guarded);
                require(guarded.read()==-1);
                stream.closeEntry();
                require(crc.getValue()==item.crc&&entry.getCrc()==item.crc&&entry.getSize()==item.length&&entry.getCompressedSize()==item.packed);
            }
            require(stream.getNextEntry()==null&&channel.size()==size);
        }
    }
}
