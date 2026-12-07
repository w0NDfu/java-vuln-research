import java
string id(Element e) { result = e.getAPrimaryQlClass() + "@" + e.getLocation().getFile().getRelativePath() + ":" + e.getLocation().getStartLine().toString() + ":" + e.getLocation().getStartColumn().toString() }
