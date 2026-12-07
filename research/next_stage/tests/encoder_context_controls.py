"""Independent benign context controls for the task's specified Encoder artifact.

Validation fixture only; never used to choose detection rules or project targets.
No E1 text, requests, probe outputs or candidate annotations are read.
"""
import base64
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import subprocess


def run(package, directory):
    assert package['coordinate']=='org.owasp.encoder:encoder:1.1.1'
    directory=Path(directory);directory.mkdir()
    binary=Path(package['archives'][0]['file'])
    source='''import org.owasp.encoder.Encode;
import java.util.Base64;
public class ContextControls {
  public static void main(String[] unused) throws Exception {
    String value="audit</script><b>context</b>&\\\"";
    String[] outputs={value, Encode.forJavaScriptSource(value), Encode.forJavaScriptBlock(value), Encode.forJavaScriptAttribute(value)};
    for(int i=0;i<outputs.length;i++) System.out.println(i+"\\t"+Base64.getEncoder().encodeToString(outputs[i].getBytes("UTF-8")));
  }
}'''
    java=directory/'ContextControls.java';java.write_text(source)
    subprocess.run(['javac','-proc:none','-cp',str(binary),str(java)],check=True,capture_output=True,text=True)
    result=subprocess.run(['java','-cp',str(directory)+':'+str(binary),'ContextControls'],check=True,capture_output=True,text=True)
    outputs={int(line.split('\t')[0]):base64.b64decode(line.split('\t')[1]).decode() for line in result.stdout.splitlines()}
    (directory/'actual-output.json').write_text(json.dumps(outputs,indent=2))
    class Attributes(HTMLParser):
        def __init__(self):
            super().__init__();self.attributes=[]
        def handle_starttag(self,tag,attrs):
            self.attributes.extend(attrs)
    parser=Attributes();parser.feed('<button onclick="var s=\''+outputs[1]+"';\">x</button>")
    try:
        json.loads('"'+outputs[2]+'"')
        block_is_json=True
    except json.JSONDecodeError:
        block_is_json=False
    checks={
        'positive_source_roundtrips_standalone_json':json.loads('"'+outputs[1]+'"')==outputs[0],
        'negative_source_not_html_script_boundary_safe':'</script>' in outputs[1].lower(),
        'positive_block_removes_literal_html_script_end':'</script>' not in outputs[2].lower(),
        'negative_block_not_general_json_encoder':not block_is_json,
        'negative_source_not_quoted_html_attribute_safe':any(k!='onclick' for k,v in parser.attributes),
    }
    return {'checks':checks,'all_passed':all(checks.values()),'source_sha256':hashlib.sha256(java.read_bytes()).hexdigest(),
            'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'tool_calls':2,
            'output_sha256':hashlib.sha256(result.stdout.encode()).hexdigest(),
            'scope':'Benign parser-boundary controls, not a project exploit or proof of a complete vulnerability chain.'}
