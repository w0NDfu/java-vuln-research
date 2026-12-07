/** Generic fact ANNOTATION_AND_FRAMEWORK_FACTS; not a vulnerability verdict. */
import java
string id(Element e) { result = e.getAPrimaryQlClass() + "@" + e.getLocation().getFile().getRelativePath() + ":" + e.getLocation().getStartLine().toString() + ":" + e.getLocation().getStartColumn().toString() }

from Annotation e
where (1=1) and e.getLocation().getFile().getRelativePath() = {{PATH}}
select "ANNOTATION", e.getLocation().getFile().getRelativePath(), e.getLocation().getStartLine(), e.getLocation().getEndLine(), e.getLocation().getStartColumn(), e.getLocation().getEndColumn(), e.getType().getQualifiedName(), e.getType().getQualifiedName(), e.getType().getQualifiedName(), e.toString(), id(e), ""
