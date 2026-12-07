/** Generic fact EXTERNAL_EFFECTS; not a vulnerability verdict. */
import java
string id(Element e) { result = e.getAPrimaryQlClass() + "@" + e.getLocation().getFile().getRelativePath() + ":" + e.getLocation().getStartLine().toString() + ":" + e.getLocation().getStartColumn().toString() }
bindingset[t]
string effectKind(string t) {
 t.matches("java.io.%") and result="FILESYSTEM_OR_STREAM"
 or t.matches("java.nio.%") and result="FILESYSTEM_OR_BUFFER"
 or t.matches("java.net.%") and result="NETWORK"
 or t.matches("java.sql.%") and result="DATABASE"
 or t.matches("java.lang.reflect.%") and result="REFLECTION"
 or t=["java.lang.Runtime","java.lang.ProcessBuilder"] and result="PROCESS"
 or t.matches("java.util.concurrent.%") and result="ASYNC_OR_RESOURCE"
 or t=["java.lang.Class","java.lang.ClassLoader"] and result="CLASS_LOADING"
 or not t.matches("java.io.%") and not t.matches("java.nio.%") and not t.matches("java.net.%") and not t.matches("java.sql.%") and not t.matches("java.lang.reflect.%") and not t.matches("java.util.concurrent.%") and not t=["java.lang.Runtime","java.lang.ProcessBuilder","java.lang.Class","java.lang.ClassLoader"] and result="UNKNOWN_EFFECT"
}

from Call e, string effect
where (1=1 and effect=effectKind(e.getCallee().getDeclaringType().getQualifiedName())) and e.getLocation().getFile().getRelativePath() = {{PATH}}
select "EXTERNAL_EFFECT", e.getLocation().getFile().getRelativePath(), e.getLocation().getStartLine(), e.getLocation().getEndLine(), e.getLocation().getStartColumn(), e.getLocation().getEndColumn(), e.getCallee().getQualifiedName(), e.getCallee().getSignature(), e.getEnclosingCallable().getDeclaringType().getQualifiedName(), effect, id(e), e.getCallee().getDeclaringType().getQualifiedName()+"#"+e.getCallee().getSignature()
