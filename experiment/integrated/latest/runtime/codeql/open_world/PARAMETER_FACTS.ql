import java
string typeName(Type t) { exists(RefType r | t=r and result=r.getQualifiedName()) or not t instanceof RefType and result=t.getName() }
from Parameter e
where e.getLocation().getFile().getRelativePath()={{PATH}}
select "METHOD_PARAMETER_IN",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),e.getCallable().getQualifiedName()+"#"+e.getCallable().getSignature()+"#"+e.getName(),e.getName()+":"+typeName(e.getType()),e.getCallable().getDeclaringType().getQualifiedName(),"DECLARED_PARAMETER_POSITION="+e.getPosition().toString(),"Parameter@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString(),""
