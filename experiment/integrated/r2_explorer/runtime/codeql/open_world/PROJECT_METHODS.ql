/** Generic fact PROJECT_METHODS; not a vulnerability verdict. */
import java
string id(Element e) { result = e.getAPrimaryQlClass() + "@" + e.getLocation().getFile().getRelativePath() + ":" + e.getLocation().getStartLine().toString() + ":" + e.getLocation().getStartColumn().toString() }

string methodKind(Callable c) { c instanceof Constructor and result="CONSTRUCTOR" or not c instanceof Constructor and result="METHOD" }
int endLine(Callable c) { exists(c.getBody()) and result=c.getBody().getLocation().getEndLine() or not exists(c.getBody()) and result=c.getLocation().getEndLine() }
int endColumn(Callable c) { exists(c.getBody()) and result=c.getBody().getLocation().getEndColumn() or not exists(c.getBody()) and result=c.getLocation().getEndColumn() }
from Callable e
where (1=1) and e.getLocation().getFile().getRelativePath() = {{PATH}}
select methodKind(e), e.getLocation().getFile().getRelativePath(), e.getLocation().getStartLine(), endLine(e), e.getLocation().getStartColumn(), endColumn(e), e.getDeclaringType().getQualifiedName() + "." + e.getName(), e.getSignature(), e.getDeclaringType().getQualifiedName(), e.toString(), id(e), ""
