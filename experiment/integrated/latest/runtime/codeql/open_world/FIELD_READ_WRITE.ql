/** Generic fact FIELD_READ_WRITE; not a vulnerability verdict. */
import java
string id(Element e) { result = e.getAPrimaryQlClass() + "@" + e.getLocation().getFile().getRelativePath() + ":" + e.getLocation().getStartLine().toString() + ":" + e.getLocation().getStartColumn().toString() }

from FieldAccess e, string k
where (1=1 and ((e.isVarWrite() and k="FIELD_WRITE") or (e.isVarRead() and k="FIELD_READ"))) and e.getLocation().getFile().getRelativePath() = {{PATH}} and e.getLocation().getStartLine() >= {{START_LINE}} and e.getLocation().getStartLine() <= {{END_LINE}}
select k, e.getLocation().getFile().getRelativePath(), e.getLocation().getStartLine(), e.getLocation().getEndLine(), e.getLocation().getStartColumn(), e.getLocation().getEndColumn(), e.getField().getDeclaringType().getQualifiedName()+"."+e.getField().getName(), e.getField().getName(), e.getEnclosingCallable().getDeclaringType().getQualifiedName(), e.toString(), id(e), id(e.getField())
