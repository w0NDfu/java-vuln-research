/** Generic fact PROJECT_TYPES; not a vulnerability verdict. */
import java
string id(Element e) { result = e.getAPrimaryQlClass() + "@" + e.getLocation().getFile().getRelativePath() + ":" + e.getLocation().getStartLine().toString() + ":" + e.getLocation().getStartColumn().toString() }

from RefType e
where (1=1) and e.getLocation().getFile().getRelativePath() = {{PATH}}
select "TYPE", e.getLocation().getFile().getRelativePath(), e.getLocation().getStartLine(), e.getLocation().getEndLine(), e.getLocation().getStartColumn(), e.getLocation().getEndColumn(), e.getQualifiedName(), e.getQualifiedName(), e.getQualifiedName(), e.toString(), id(e), ""
