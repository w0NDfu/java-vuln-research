"""Bounded, version-bound dependency source, selected by exact observed calls."""
from pathlib import Path
import hashlib
import zipfile
import re
from .entity_identity import digest


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class DependencyContracts:
    def __init__(self, workspace, catalog, graph):
        self.workspace=Path(workspace).resolve()
        self.catalog=catalog
        self.entities={e['entity_id']:e for e in graph['entities']}
        if catalog['source_hash']!=graph['source_hash']:
            raise ValueError('dependency catalog source mismatch')
        if not isinstance(catalog['entries'],list) or len(catalog['entries'])>32:
            raise ValueError('bounded dependency catalog required')
        self.entries={}
        for entry in catalog['entries']:
            key=(entry['qualified_name'],entry['signature'])
            if key in self.entries:raise ValueError('ambiguous dependency contract')
            self.entries[key]=entry
        # A source lookup is shared across unresolved occurrences of the same
        # textual owner/arity. Preserve each observed entity in returned proofs.
        for entity in self.entities.values():
            qualified=entity.get('qualified_name','')
            if entity.get('kind')=='CALL' and qualified.startswith('JOERN_SYNTHETIC_OR_UNRESOLVED:'):
                entry=self.entries.get((qualified.split(':',2)[-1],entity.get('signature')))
                if entry is not None and 'maven_artifact_index' in entry:
                    self.entries[(qualified,entity['signature'])]=entry
        self._check_artifacts()

    def _local(self, name):
        path=Path(name).resolve()
        if not path.is_relative_to(self.workspace) or not path.is_file():
            raise ValueError('dependency artifact outside isolated workspace')
        return path

    def _check_artifacts(self):
        c=self.catalog
        if sha(self._local(c['java_binary']))!=c['java_binary_sha256']:
            raise ValueError('dependency runtime changed')
        if sha(self._local(c['java_release']))!=c['java_release_sha256']:
            raise ValueError('dependency release changed')
        release=self._local(c['java_release']).read_text()
        if 'JAVA_VERSION="'+c['version']+'"' not in release:
            raise ValueError('dependency version mismatch')
        if sha(self._local(c['archive']))!=c['archive_sha256']:
            raise ValueError('dependency source archive changed')
        artifacts=c.get('maven_artifacts',[])
        if len(artifacts)>8:raise ValueError('bounded Maven artifacts required')
        for artifact in artifacts:
            archive=self._local(artifact['archive'])
            if sha(archive)!=artifact['archive_sha256'] or hashlib.new(artifact['published_checksum_algorithm'],archive.read_bytes()).hexdigest()!=artifact['published_checksum']:
                raise ValueError('declared dependency source archive changed')
            pom=Path(artifact['pom']).resolve();root=Path(artifact['declaration_source_root']).resolve()
            if not pom.is_relative_to(root) or artifact['declaration_source_hash']!=c['source_hash'] or sha(pom)!=artifact['pom_sha256']:
                raise ValueError('dependency project declaration changed')

    def matching_calls(self, proofs):
        return sorted(eid for eid,e in self.entities.items()
                      if e['kind']=='CALL' and (e['qualified_name'],e['signature']) in self.entries
                      and any(p.get('file')==e['path'] and p['start_line']<=e['start_line']
                              and e['end_line']<=p['end_line'] for p in proofs))[:4]

    def read(self, entity_id):
        self._check_artifacts()
        entity=self.entities.get(entity_id)
        if entity is None or entity['kind']!='CALL':raise ValueError('observed call required')
        entry=self.entries.get((entity['qualified_name'],entity['signature']))
        if entry is None:raise ValueError('no exact version-bound contract for call')
        artifact=(self.catalog['maven_artifacts'][entry['maven_artifact_index']]
                  if 'maven_artifact_index' in entry else None)
        archive=artifact['archive'] if artifact else self.catalog['archive']
        with zipfile.ZipFile(archive) as z:
            raw=z.read(entry['member'])
            known_types={(n if artifact else n.split('/',1)[1])[:-5].replace('/','.') for n in z.namelist() if '/' in n and n.endswith('.java')}
        if hashlib.sha256(raw).hexdigest()!=entry['member_sha256']:
            raise ValueError('dependency member changed')
        lines=raw.decode('utf-8').splitlines();first,last=entry['start_line'],entry['end_line']
        if type(first)is not int or type(last)is not int or not 1<=first<=last<=len(lines) or last-first>=80:
            raise ValueError('bounded contract source span required')
        declaration=entry['declaration']
        if not isinstance(declaration,str) or declaration not in lines[first-1:last]:
            raise ValueError('exact contract declaration absent')
        owner,method=entity['qualified_name'].rsplit('.',1)
        if artifact:owner=entry['source_owner']
        if not (entry['member'].endswith('/'+owner.replace('.','/')+'.java') or (artifact and entry['member']==owner.replace('.','/')+'.java')):
            raise ValueError('contract source owner mismatch')
        # Parameterized overloads need exact AST types and explicit imports;
        # interface inheritance and unresolved simple types are never guessed.
        from .jdk_contract_catalog import declaration_window,signature_parameters
        if artifact and entry['source_binding']=='UNIQUE_OWNER_ARITY_SOURCE_LOOKUP_NOT_RESOLVED_DISPATCH':
            from .maven_contract_catalog import declaration_candidates
            arity=re.fullmatch(re.escape(method)+r'\(([0-8])\)',entity['signature'])
            matches=declaration_candidates(raw,method,int(arity[1])) if arity else []
            if len(matches)!=1 or any(entry.get(k)!=v for k,v in matches[0].items()):raise ValueError('ambiguous unresolved-call source lookup')
            params=None
        else:params=signature_parameters(entity['signature'],method)
        if params:
            expected,status=declaration_window(raw,method,params,known_types=known_types)
            if not expected or (not artifact and entry.get('parameter_types')!=list(params)) or any(entry.get(k)!=expected[k] for k in expected):raise ValueError('unsupported or mismatched dependency signature')
        elif params is not None and (entity['signature']!=method+'()' or not re.search(r'\b'+re.escape(method)+r'\s*\(\s*\)',declaration)):raise ValueError('unsupported or mismatched dependency signature')
        proof={'evidence_grade':'SOURCE_OBSERVED','candidate_step_eligible':False,
               'origin':'VERSION_BOUND_DEPENDENCY_SOURCE','source_hash':self.catalog['source_hash'],
               'observed_call_entity':entity_id,'qualified_name':entity['qualified_name'],
               'signature':entity['signature'],'version':artifact['version'] if artifact else self.catalog['version'],
               'archive_sha256':artifact['archive_sha256'] if artifact else self.catalog['archive_sha256'],'member':entry['member'],
               'member_sha256':entry['member_sha256'],'start_line':first,'end_line':last,
               'source':'\n'.join(str(i)+' | '+lines[i-1] for i in range(first,last+1)),
               'limitations':'Dependency semantics only; not deployed reachability or a candidate step'}
        if artifact:
            proof.update(dependency_coordinate=':'.join(artifact[k] for k in ('groupId','artifactId','version')),
                         source_binding=entry['source_binding'],declaration_pom_sha256=artifact['pom_sha256'],
                         limitations='Declared Maven source only, not deployed binary identity. Unresolved-call source lookup does not establish dispatch, a native relation or runtime feasibility.')
        return {**proof,'evidence_id':'contract-'+digest(proof)}

    def validate_delivered(self, proof):
        return self.read(proof['observed_call_entity'])==proof
