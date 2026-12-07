import java
string id(Element e) { result=e.getAPrimaryQlClass()+"@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString() }
string kind(Expr e) {
 e instanceof Call and result="CALL"
 or e instanceof FieldAccess and result="FIELD_ACCESS"
 or e instanceof VarAccess and not e instanceof FieldAccess and result="IDENTIFIER"
 or e instanceof Literal and result="LITERAL"
 or not e instanceof Call and not e instanceof VarAccess and not e instanceof Literal and result="EXPRESSION"
}
string qualified(Expr e) { exists(Call c | e=c and result=c.getCallee().getQualifiedName()) or exists(FieldAccess f | e=f and result=f.getField().getQualifiedName()+"#ACCESS") or not e instanceof Call and not e instanceof FieldAccess and result="" }
string signature(Expr e) { exists(Call c | e=c and result=c.getCallee().getSignature()) or exists(FieldAccess f | e=f and result=f.getField().getName()) or not e instanceof Call and not e instanceof FieldAccess and result="" }
from Expr e
where e.getLocation().getFile().getRelativePath()={{PATH}} and e.getLocation().getStartLine()>={{START_LINE}} and e.getLocation().getStartLine()<={{END_LINE}}
select kind(e),e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),qualified(e),signature(e),e.getEnclosingCallable().getDeclaringType().getQualifiedName(),e.getAPrimaryQlClass(),id(e),""
