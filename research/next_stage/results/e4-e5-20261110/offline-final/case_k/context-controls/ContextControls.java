import org.owasp.encoder.Encode;
import java.util.Base64;
public class ContextControls {
  public static void main(String[] unused) throws Exception {
    String value="audit</script><b>context</b>&\"";
    String[] outputs={value, Encode.forJavaScriptSource(value), Encode.forJavaScriptBlock(value), Encode.forJavaScriptAttribute(value)};
    for(int i=0;i<outputs.length;i++) System.out.println(i+"\t"+Base64.getEncoder().encodeToString(outputs[i].getBytes("UTF-8")));
  }
}