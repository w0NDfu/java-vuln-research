import java
predicate fact(Element e,string name) {
 exists(Call c | e=c and c.getCallee().getDeclaringType().getQualifiedName().matches("java.sql.%") and name=c.getCallee().getQualifiedName())
 or exists(Annotation a | e=a and (a.getType().hasQualifiedName("javax.persistence",["Entity","Table","Id","Column"]) or a.getType().hasQualifiedName("jakarta.persistence",["Entity","Table","Id","Column"]) or a.getType().getQualifiedName().matches("org.apache.ibatis.annotations.%")) and name=a.getType().getQualifiedName())
}
from Element e,string name
where e.getLocation().getFile().getRelativePath()={{PATH}} and fact(e,name)
select "PERSISTENCE_FACT",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),name,"","","OBSERVED_TYPED_API_OR_ANNOTATION_NOT_A_VERIFIED_MAPPING",e.getAPrimaryQlClass()+"@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString(),""
