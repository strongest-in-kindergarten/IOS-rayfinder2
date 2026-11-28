package com.rayfinder.java;
import java.util.*;
import java.nio.file.*;
public class Oracle {
  public static void main(String[] args) throws Exception {
    String txt = new String(Files.readAllBytes(Paths.get(args[0])), java.nio.charset.StandardCharsets.UTF_8);
    List<String> links = Sources.extract(txt);
    List<Object> records = new ArrayList<>();
    int max = links.size();
    for(int i=0;i<max;i++) {
      String link=links.get(i); Models.Cfg c=Parser.parse(link);
      Map<String,Object> m=new LinkedHashMap<>(); m.put("link", link);
      m.put("valid", c!=null); if(c!=null) { m.put("id",c.id); m.put("outbound",c.outbound); m.put("safe",Safety.passes(c,new Models.Settings(),new long[0])); }
      records.add(m);
    }
    System.out.print(Json.stringify(records));
  }
}
