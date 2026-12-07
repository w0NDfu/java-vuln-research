"""Verified-fact rescan tasks delivered to the same four workers."""
from research.next_stage.evidence_rescan.tasks import RescanGenerator


class EvidenceRescan:
    def __init__(self, graph):
        self.graph = graph
        self.generator = RescanGenerator(enabled=True)

    def generate(self, candidate, verdict, confirmed_facts, explored, *, semantic_review=None):
        if verdict in {'TP', 'FP'}:
            if (not semantic_review or semantic_review.get('source') != 'independent_semantic_review'
                    or semantic_review.get('candidate_path_id') != candidate['candidate_path_id']
                    or semantic_review.get('verdict') != verdict or not semantic_review.get('reason')
                    or not semantic_review.get('evidence_ids')
                    or any(ref not in self.graph.edges for ref in semantic_review['evidence_ids'])):
                return []
        targets = []
        origin_methods = {n['entity_id'] for n in candidate['ordered_nodes']}
        source_methods = {self.graph.nodes[end].get('method_id')
                          for edge in self.graph.edges.values() for end in (edge['source'], edge['target'])}
        # Callers supply verified facts, never benchmark labels or location hits.
        valid = []
        for fact in confirmed_facts:
            refs = fact.get('evidence_ids', [])
            if (fact.get('status') == 'CONFIRMED' and refs and all(ref in self.graph.edges for ref in refs)
                    and fact.get('file') in self.graph.files
                    and fact.get('source_hash') == self.graph.files[fact['file']]['sha256']):
                valid.append(fact)
        for method in sorted(source_methods-{None}):
            if method in explored or method in origin_methods:
                continue
            for ref in self.graph.method_edges[method]:
                edge = self.graph.edges[ref]
                if any(self.graph.nodes[end].get('method_id') in origin_methods
                       for end in (edge['source'], edge['target'])):
                    targets.append({'method_id': method, 'relation': edge['relation_type'], 'evidence_ids': [ref]})
                    break
        tasks = self.generator.generate(candidate, verdict, valid, targets, budget=2)
        for task in tasks:
            task['semantic_review'] = semantic_review
            if verdict == 'FP':
                task['search_pattern']['intent'] = 'find_same_effect_without_the_confirmed_protection'
        return tasks

    def deliver(self, task, workers):
        worker = next(w for w in workers if w.cwe == task['worker'])
        worker.done = False
        worker.enqueue_task(task)
        task['status'] = 'ASSIGNED_TO_WORKER'
