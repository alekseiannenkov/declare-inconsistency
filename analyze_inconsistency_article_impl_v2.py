#!/usr/bin/env python3
"""
Анализ согласованности ограничений в декларативных моделях процессов.
Реализация алгоритмов по разделам 6.2 и 8 курсовой работы.

Изменения:
1) время экспериментов измеряется в миллисекундах;
2) вывод в консоль выровнен по столбцам;
3) при равной culpability сначала удаляются negative-ограничения, затем obligatory;
4) на каждой итерации все найденные MIS логгируются в отдельные файлы.
"""

import re
import time
import logging
from pathlib import Path
from collections import defaultdict, Counter
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple, Optional, Iterable, Any

import pandas as pd
import networkx as nx

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

TOP = "⊤"


@dataclass(frozen=True)
class DeclareConstraint:
    template: str
    activate: Optional[str]
    target: Optional[str]
    support: float = 0.0
    confidence: float = 0.0
    coverage: float = 0.0

    def __str__(self) -> str:
        if self.activate is not None and self.target is not None:
            return f"{self.template}({self.activate},{self.target})"
        if self.activate is not None:
            return f"{self.template}({self.activate})"
        return self.template

    @property
    def params(self) -> Tuple[Optional[str], Optional[str]]:
        return (self.activate, self.target)

    def is_binary(self) -> bool:
        return self.activate is not None and self.target is not None

    def is_negative(self) -> bool:
        return self.template.startswith('Not')


@dataclass
class Candidate:
    candidate_type: str
    constraints: Set[DeclareConstraint]
    meta: Dict[str, Any] = field(default_factory=dict)

@dataclass
class RedundancyCandidate:
    inspected: DeclareConstraint
    candidate_type: str  # obligatory_path | restrictive_path | restrictive_cycle
    path_vertices: List[str]
    path_constraints: List[DeclareConstraint]
    tail_constraint: Optional[DeclareConstraint] = None
    meta: Dict[str, Any] = field(default_factory=dict)

@dataclass
class RedundancyCheckResult:
    constraint: DeclareConstraint
    is_redundant: bool
    supporting_candidate: Optional[RedundancyCandidate] = None
    sigma_min: List[str] = field(default_factory=list)
    sigma_max: List[str] = field(default_factory=list)

POSITIONAL_TEMPLATES = {
    'Init', 'End',
    'ChainResponse', 'ChainPrecedence', 'ChainSuccession',
    'NotChainResponse', 'NotChainPrecedence', 'NotChainSuccession',
}

OBLIGATORY_TEMPLATES = {
    'Existence', 'Participation', 'AtLeast1',
    'Choice', 'ExclusiveChoice',
    'CoExistence', 'RespondedExistence',
    'Response', 'AlternateResponse', 'ChainResponse',
    'Precedence', 'AlternatePrecedence', 'ChainPrecedence',
    'Succession', 'AlternateSuccession', 'ChainSuccession',
    'Init', 'End',
}

RESTRICTIVE_TEMPLATES = {
    'Absence', 'AtMost1', 'AtMostOne',
    'NotCoExistence', 'NotSuccession', 'NotChainSuccession',
    'NotResponse', 'NotChainResponse',
    'NotPrecedence', 'NotChainPrecedence',
    'NotRespondedExistence',
}

ENTAILMENT_TEMPLATES = {
    'RespondedExistence',
    'Response', 'AlternateResponse',
    'Precedence', 'AlternatePrecedence',
    'CoExistence',
    'Succession', 'AlternateSuccession',
    'NotCoExistence', 'NotSuccession',
}

SUPPORTED_REDUNDANCY_TEMPLATES = ENTAILMENT_TEMPLATES | {'Existence'}

RESPONSE_FAMILY = {'Response', 'AlternateResponse', 'ChainResponse'}
PRECEDENCE_FAMILY = {'Precedence', 'AlternatePrecedence', 'ChainPrecedence'}
SUCCESSION_FAMILY = {'Succession', 'AlternateSuccession', 'ChainSuccession'}


def is_positional(c: DeclareConstraint) -> bool:
    return c.template in POSITIONAL_TEMPLATES


def is_obligatory(c: DeclareConstraint) -> bool:
    return c.template in OBLIGATORY_TEMPLATES


def is_restrictive(c: DeclareConstraint) -> bool:
    return c.template in RESTRICTIVE_TEMPLATES


def family(c: DeclareConstraint) -> str:
    if c.template in RESPONSE_FAMILY:
        return 'Response'
    if c.template in PRECEDENCE_FAMILY:
        return 'Precedence'
    if c.template in SUCCESSION_FAMILY:
        return 'Succession'
    if c.template == 'RespondedExistence':
        return 'RespondedExistence'
    if c.template == 'CoExistence':
        return 'CoExistence'
    return c.template


def _clean_minerful_line(line: str) -> str:
    line = re.sub(r'\x1B\[[0-9;?]*[ -/]*[@-~]', '', line)
    line = line.replace('\x1b', '')
    return line.strip()


def parse_minerful_output(filepath: str, min_support: float = 0.0) -> List[DeclareConstraint]:
    constraints: List[DeclareConstraint] = []
    unary_templates = {
        'Absence', 'Participation', 'Existence', 'AtLeast1', 'AtLeast2', 'AtLeast3',
        'AtMost1', 'AtMost2', 'AtMost3', 'AtMostOne', 'Init', 'End', 'Last'
    }
    binary_templates = {
        'Choice', 'ExclusiveChoice',
        'RespondedExistence', 'Response', 'AlternateResponse', 'ChainResponse',
        'Precedence', 'AlternatePrecedence', 'ChainPrecedence',
        'CoExistence', 'Succession', 'AlternateSuccession', 'ChainSuccession',
        'NotRespondedExistence', 'NotResponse', 'NotAlternateResponse', 'NotChainResponse',
        'NotPrecedence', 'NotAlternatePrecedence', 'NotChainPrecedence',
        'NotCoExistence', 'NotSuccession', 'NotChainSuccession',
        'NotChoice', 'NotExclusiveChoice'
    }
    known_templates = sorted(unary_templates | binary_templates, key=len, reverse=True)
    pattern = re.compile(
        r'^\s*(' + '|'.join(re.escape(t) for t in known_templates) + r')\s*'
        r'\(\s*([^)]+?)\s*\)'
        r'.*?tr\.conf\.\s*:\s*([0-9]*\.?[0-9]+)\s*;'
        r'.*?tr\.covr\.\s*:\s*([0-9]*\.?[0-9]+)\s*;'
        r'.*?tr\.supp\.\s*:\s*([0-9]*\.?[0-9]+)\s*;',
        re.IGNORECASE
    )

    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for raw_line in f:
            line = _clean_minerful_line(raw_line)
            if not line:
                continue
            if line.startswith('INFO') or line.startswith('Unknown extension'):
                continue
            if line.startswith('Computing') or line.startswith('Done!') or line.startswith('Timings'):
                continue
            if line.startswith("'Operation code") or line.startswith("'M-"):
                continue
            if line.startswith('{') or line.startswith('}'):
                continue
            if line.startswith('[') and '=>' in line:
                continue
            if 'Total KB' in line or 'Maximum memory usage' in line:
                continue
            if set(line) <= {'|'}:
                continue

            m = pattern.search(line)
            if not m:
                continue

            template = m.group(1).strip()
            params_str = m.group(2).strip()
            confidence = float(m.group(3))
            coverage = float(m.group(4))
            support = float(m.group(5))
            if support < min_support:
                continue

            params = [p.strip() for p in params_str.split(',') if p.strip()]
            norm_template = {'Last': 'End', 'Participation': 'Existence', 'AtMostOne': 'AtMost1'}.get(template, template)

            if norm_template in unary_templates:
                if len(params) == 1:
                    constraints.append(DeclareConstraint(norm_template, params[0], None, support, confidence, coverage))
            else:
                if len(params) == 2:
                    constraints.append(DeclareConstraint(norm_template, params[0], params[1], support, confidence, coverage))

    logger.info(f"Загружено {len(constraints)} ограничений из {filepath} (support >= {min_support})")
    return constraints


def _build_df_structures(constraints: Iterable[DeclareConstraint]) -> Tuple[nx.DiGraph, Set[Tuple[str, str]], Dict[Tuple[str, str], List[DeclareConstraint]]]:
    G = nx.DiGraph()
    G.add_node(TOP)
    forbidden_edges: Set[Tuple[str, str]] = set()
    edge_to_constraints: Dict[Tuple[str, str], List[DeclareConstraint]] = defaultdict(list)

    for c in constraints:
        if not is_positional(c):
            continue
        edges: List[Tuple[str, str]] = []
        if c.template == 'Init' and c.activate is not None:
            edges.append((TOP, c.activate))
        elif c.template == 'End' and c.activate is not None:
            edges.append((c.activate, TOP))
        elif c.template in {'ChainResponse', 'ChainPrecedence'} and c.is_binary():
            edges.append((c.activate, c.target))
        elif c.template == 'ChainSuccession' and c.is_binary():
            edges.append((c.activate, c.target))
            edges.append((c.target, c.activate))
        elif c.template in {'NotChainSuccession', 'NotChainResponse', 'NotChainPrecedence'} and c.is_binary():
            forbidden_edges.add((c.activate, c.target))
            continue

        for e in edges:
            G.add_edge(*e)
            edge_to_constraints[e].append(c)

    return G, forbidden_edges, edge_to_constraints


def _detect_positional_conflict(constraints: Iterable[DeclareConstraint]) -> Optional[Set[DeclareConstraint]]:
    G, forbidden_edges, edge_to_constraints = _build_df_structures(constraints)
    conflict: Set[DeclareConstraint] = set()

    for v in G.nodes():
        in_edges = list(G.in_edges(v))
        if len(in_edges) > 1:
            for e in in_edges:
                conflict.update(edge_to_constraints[e])
            return conflict

    for v in G.nodes():
        out_edges = list(G.out_edges(v))
        if len(out_edges) > 1:
            for e in out_edges:
                conflict.update(edge_to_constraints[e])
            return conflict

    for e in G.edges():
        if e in forbidden_edges:
            conflict.update(edge_to_constraints[e])
            for c in constraints:
                if c.template in {'NotChainSuccession', 'NotChainResponse', 'NotChainPrecedence'} and c.is_binary() and (c.activate, c.target) == e:
                    conflict.add(c)
            return conflict

    try:
        for cyc in nx.simple_cycles(G):
            if TOP in cyc:
                cyc_edges = [(cyc[i], cyc[(i + 1) % len(cyc)]) for i in range(len(cyc))]
                for e in cyc_edges:
                    conflict.update(edge_to_constraints[e])
                return conflict
    except Exception:
        pass

    return None


def normalize_position_part(constraints: List[DeclareConstraint]) -> Tuple[Optional[str], Optional[List[DeclareConstraint]], Optional[Dict[str, str]]]:
    positional = [c for c in constraints if is_positional(c)]
    conflict = _detect_positional_conflict(positional)
    if conflict is not None:
        return "Conflict", None, None

    G, _, _ = _build_df_structures(positional)

    UG = nx.Graph()
    UG.add_node(TOP)
    UG.add_nodes_from(G.nodes())
    for u, v in G.edges():
        UG.add_edge(u, v)

    event_to_block: Dict[str, str] = {}
    for comp in nx.connected_components(UG):
        comp = set(comp)
        if comp == {TOP}:
            continue
        block_name = "[" + "|".join(sorted(comp)) + "]"
        for node in comp:
            if node != TOP:
                event_to_block[node] = block_name

    all_events = set()
    for c in constraints:
        if c.activate is not None:
            all_events.add(c.activate)
        if c.target is not None:
            all_events.add(c.target)

    for e in all_events:
        if e not in event_to_block:
            event_to_block[e] = e

    Kb: List[DeclareConstraint] = []
    for c in constraints:
        if is_positional(c):
            continue
        a = event_to_block.get(c.activate, c.activate) if c.activate is not None else None
        t = event_to_block.get(c.target, c.target) if c.target is not None else None
        Kb.append(DeclareConstraint(c.template, a, t, c.support, c.confidence, c.coverage))

    uniq: Dict[Tuple[str, Optional[str], Optional[str]], DeclareConstraint] = {}
    for c in Kb:
        uniq[(c.template, c.activate, c.target)] = c

    return None, list(uniq.values()), event_to_block


def find_type_I_candidates(constraints: List[DeclareConstraint]) -> List[Candidate]:
    positional = [c for c in constraints if is_positional(c)]
    if not positional:
        return []
    conflict = _detect_positional_conflict(positional)
    if conflict is None:
        return []
    return [Candidate('I', set(conflict), {})]


def verify_mis_I(candidate: Candidate, full_constraints: List[DeclareConstraint]) -> Tuple[bool, Optional[List[DeclareConstraint]], Optional[Dict[str, str]]]:
    M = list(candidate.constraints)
    status, _, _ = normalize_position_part(M)
    if status != "Conflict":
        status_full, Kb, mapping = normalize_position_part(full_constraints)
        if status_full == "Conflict":
            return False, None, None
        return False, Kb, mapping

    for c in M:
        reduced = [x for x in M if x != c]
        status_red, _, _ = normalize_position_part(reduced)
        if status_red == "Conflict":
            return False, None, None

    return True, None, None


class EntailmentGraph:
    def __init__(self, constraints: Iterable[DeclareConstraint]):
        self.constraints = [c for c in constraints if c.template in ENTAILMENT_TEMPLATES and c.is_binary()]
        self.G = nx.DiGraph()
        self.edge_to_constraints: Dict[Tuple[str, str], List[DeclareConstraint]] = defaultdict(list)

        for c in self.constraints:
            if c.template in {'CoExistence', 'Succession', 'AlternateSuccession', 'NotCoExistence'}:
                edges = [(c.activate, c.target), (c.target, c.activate)]
            else:
                edges = [(c.activate, c.target)]
            for e in edges:
                self.G.add_edge(*e)
                self.edge_to_constraints[e].append(c)

    def constraints_on_path(self, path: List[str]) -> Set[DeclareConstraint]:
        res: Set[DeclareConstraint] = set()
        for i in range(len(path) - 1):
            res.update(self.edge_to_constraints.get((path[i], path[i + 1]), []))
        return res

class RedundancyGraph:
    def __init__(self, constraints: Iterable[DeclareConstraint]):
        self.constraints = [
            c for c in constraints
            if c.template in SUPPORTED_REDUNDANCY_TEMPLATES
            and (c.template == 'Existence' or c.is_binary())
        ]

        self.obligatory_graph = nx.DiGraph()
        self.obligatory_graph.add_node(TOP)

        self.obligatory_edges: Dict[Tuple[str, str], List[DeclareConstraint]] = defaultdict(list)
        self.restrictive_edges: Dict[Tuple[str, str], List[DeclareConstraint]] = defaultdict(list)

        for c in self.constraints:
            if c.template == 'Existence' and c.activate is not None:
                edge = (TOP, c.activate)
                self.obligatory_graph.add_edge(*edge)
                self.obligatory_edges[edge].append(c)
                continue

            if not c.is_binary():
                continue

            if is_obligatory(c):
                if c.template in {'CoExistence', 'Succession', 'AlternateSuccession'}:
                    edges = [(c.activate, c.target), (c.target, c.activate)]
                else:
                    edges = [(c.activate, c.target)]

                for edge in edges:
                    self.obligatory_graph.add_edge(*edge)
                    self.obligatory_edges[edge].append(c)

            elif is_restrictive(c):
                if c.template == 'NotCoExistence':
                    edges = [(c.activate, c.target), (c.target, c.activate)]
                else:
                    edges = [(c.activate, c.target)]

                for edge in edges:
                    self.restrictive_edges[edge].append(c)

    def shortest_obligatory_path(self, start: str, target: str) -> Optional[List[str]]:
        try:
            path = nx.shortest_path(self.obligatory_graph, start, target)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

        if len(path) < 2:
            return None
        return path

    def obligatory_constraints_on_path(self, path: List[str]) -> List[DeclareConstraint]:
        constraints: List[DeclareConstraint] = []
        for i in range(len(path) - 1):
            constraints.extend(self.obligatory_edges.get((path[i], path[i + 1]), []))
        return constraints


def _redundancy_candidate_pool(
    constraints: Iterable[DeclareConstraint],
    inspected: DeclareConstraint,
) -> List[DeclareConstraint]:
    return [
        c for c in constraints
        if c != inspected
        and not is_positional(c)
        and c.template in SUPPORTED_REDUNDANCY_TEMPLATES
    ]


def _dedup_redundancy_candidates(
    candidates: List[RedundancyCandidate],
) -> List[RedundancyCandidate]:
    uniq: Dict[Tuple[str, Tuple[str, ...], Tuple[str, ...], Optional[str]], RedundancyCandidate] = {}

    for cand in candidates:
        key = (
            cand.candidate_type,
            tuple(cand.path_vertices),
            tuple(sorted(str(c) for c in cand.path_constraints)),
            str(cand.tail_constraint) if cand.tail_constraint is not None else None,
        )
        uniq[key] = cand

    return list(uniq.values())


def find_redundancy_candidates_for_constraint(
    constraints: List[DeclareConstraint],
    inspected: DeclareConstraint,
) -> List[RedundancyCandidate]:
    if is_positional(inspected):
        return []

    if not inspected.is_binary():
        return []

    pool = _redundancy_candidate_pool(constraints, inspected)
    graph = RedundancyGraph(pool)
    candidates: List[RedundancyCandidate] = []

    starts: List[str] = [TOP]
    if inspected.activate is not None and inspected.activate != TOP:
        starts.append(inspected.activate)

    if is_obligatory(inspected):
        for start in starts:
            path = graph.shortest_obligatory_path(start, inspected.target)
            if not path:
                continue

            path_constraints = graph.obligatory_constraints_on_path(path)
            if not path_constraints:
                continue

            candidates.append(
                RedundancyCandidate(
                    inspected=inspected,
                    candidate_type='obligatory_path',
                    path_vertices=path,
                    path_constraints=path_constraints,
                    meta={
                        'start': start,
                        'target': inspected.target,
                    },
                )
            )

    elif is_restrictive(inspected):
        # Случай 1: obligatory-prefix + restrictive-tail, не содержащий inspected edge
        for start in starts:
            if start in graph.obligatory_graph:
                try:
                    reachable = nx.single_source_shortest_path(graph.obligatory_graph, start)
                except nx.NodeNotFound:
                    reachable = {start: [start]}
            else:
                reachable = {start: [start]}

            for (u, v), restrictive_constraints in graph.restrictive_edges.items():
                if v != inspected.target:
                    continue
                if u not in reachable:
                    continue

                prefix_vertices = reachable[u]
                prefix_constraints = graph.obligatory_constraints_on_path(prefix_vertices)

                for tail in restrictive_constraints:
                    candidates.append(
                        RedundancyCandidate(
                            inspected=inspected,
                            candidate_type='restrictive_path',
                            path_vertices=prefix_vertices + [v],
                            path_constraints=prefix_constraints + [tail],
                            tail_constraint=tail,
                            meta={
                                'start': start,
                                'tail_from': u,
                                'target': v,
                            },
                        )
                    )

        # Случай 2: цикл, содержащий inspected edge
        # Ищем obligatory-path от b назад к a, чтобы получить цикл a -> b -> ... -> a
        cycle_return_path = graph.shortest_obligatory_path(inspected.target, inspected.activate)
        if cycle_return_path is not None:
            cycle_constraints = [inspected] + graph.obligatory_constraints_on_path(cycle_return_path)
            cycle_vertices = [inspected.activate] + cycle_return_path

            candidates.append(
                RedundancyCandidate(
                    inspected=inspected,
                    candidate_type='restrictive_cycle',
                    path_vertices=cycle_vertices,
                    path_constraints=cycle_constraints,
                    tail_constraint=inspected,
                    meta={
                        'cycle_start': inspected.activate,
                        'inspected_edge': (inspected.activate, inspected.target),
                    },
                )
            )

    return _dedup_redundancy_candidates(candidates)


def find_all_redundancy_candidates(
    constraints: List[DeclareConstraint],
) -> Dict[DeclareConstraint, List[RedundancyCandidate]]:
    result: Dict[DeclareConstraint, List[RedundancyCandidate]] = {}

    for c in constraints:
        candidates = find_redundancy_candidates_for_constraint(constraints, c)
        if candidates:
            result[c] = candidates

    return result

def _longest_pred_path_in_condensation(cond: nx.DiGraph, target_scc: int) -> List[int]:
    rev = cond.reverse(copy=False)
    topo = list(nx.topological_sort(rev))
    dist = {v: float('-inf') for v in rev.nodes()}
    parent = {v: None for v in rev.nodes()}
    dist[target_scc] = 0

    for v in topo:
        for w in rev.successors(v):
            if dist[v] + 1 > dist[w]:
                dist[w] = dist[v] + 1
                parent[w] = v

    starts = [v for v, d in dist.items() if d >= 0]
    if not starts:
        return [target_scc]

    start = max(starts, key=lambda x: dist[x])
    path = [start]
    cur = start
    while cur != target_scc and parent[cur] is not None:
        cur = parent[cur]
        path.append(cur)
    return path


def _dedup_candidates(candidates: List[Candidate]) -> List[Candidate]:
    uniq: Dict[Tuple[str, Tuple[str, ...]], Candidate] = {}
    for cand in candidates:
        key = (cand.candidate_type, tuple(sorted(str(c) for c in cand.constraints)))
        uniq[key] = cand
    return list(uniq.values())


def find_type_II_candidates(constraints: List[DeclareConstraint]) -> List[Candidate]:
    eg = EntailmentGraph(constraints)
    G = eg.G
    candidates: List[Candidate] = []

    if len(G.nodes()) == 0:
        return candidates

    sccs = list(nx.strongly_connected_components(G))
    cond = nx.condensation(G, sccs)
    scc_list = [set(comp) for comp in sccs]

    for scc_id, comp in enumerate(scc_list):
        is_cycle = len(comp) >= 2 or (len(comp) == 1 and G.has_edge(next(iter(comp)), next(iter(comp))))
        if not is_cycle:
            continue

        cycle_constraints: Set[DeclareConstraint] = set()
        for u in comp:
            for v in G.successors(u):
                if v in comp:
                    cycle_constraints.update(eg.edge_to_constraints[(u, v)])

        pred_path_scc = _longest_pred_path_in_condensation(cond, scc_id)
        pred_constraints: Set[DeclareConstraint] = set()
        pred_vertex_path: List[str] = []

        if len(pred_path_scc) >= 2:
            for i in range(len(pred_path_scc) - 1):
                src_nodes = scc_list[pred_path_scc[i]]
                dst_nodes = scc_list[pred_path_scc[i + 1]]
                chosen_edge = None
                for u in src_nodes:
                    for v in G.successors(u):
                        if v in dst_nodes:
                            chosen_edge = (u, v)
                            break
                    if chosen_edge is not None:
                        break
                if chosen_edge is not None:
                    pred_constraints.update(eg.edge_to_constraints[chosen_edge])
                    if not pred_vertex_path:
                        pred_vertex_path.append(chosen_edge[0])
                    pred_vertex_path.append(chosen_edge[1])

        cand_constraints = cycle_constraints | pred_constraints
        if cand_constraints:
            entry_vertex = pred_vertex_path[-1] if pred_vertex_path else next(iter(comp))
            candidates.append(Candidate('II', cand_constraints, {
                'cycle_scc': scc_id,
                'cycle_nodes': set(comp),
                'pred_scc_path': pred_path_scc,
                'pred_vertex_path': pred_vertex_path,
                'entry_vertex': entry_vertex,
            }))

    return _dedup_candidates(candidates)


def _one_pair_of_edge_disjoint_paths(G: nx.DiGraph, s: str, t: str) -> Optional[Tuple[List[str], List[str]]]:
    try:
        paths = list(nx.edge_disjoint_paths(G, s, t))
        if len(paths) >= 2:
            return paths[0], paths[1]
    except nx.NetworkXNoPath:
        return None
    return None


def _find_end_restrictive_constraint(candidates: Iterable[DeclareConstraint], edge: Tuple[str, str]) -> Optional[DeclareConstraint]:
    for c in candidates:
        if c.is_binary() and (c.activate, c.target) == edge and is_restrictive(c):
            return c
    return None


def find_type_III_candidates(constraints: List[DeclareConstraint]) -> List[Candidate]:
    eg = EntailmentGraph(constraints)
    G = eg.G
    candidates: List[Candidate] = []

    for s in G.nodes():
        for t in G.nodes():
            if s == t:
                continue
            pair = _one_pair_of_edge_disjoint_paths(G, s, t)
            if pair is None:
                continue
            p1, p2 = pair
            if len(p1) < 2 or len(p2) < 2:
                continue

            p1_edges = [(p1[i], p1[i + 1]) for i in range(len(p1) - 1)]
            p2_edges = [(p2[i], p2[i + 1]) for i in range(len(p2) - 1)]

            cset1 = list(eg.constraints_on_path(p1))
            cset2 = list(eg.constraints_on_path(p2))
            end1 = _find_end_restrictive_constraint(cset1, p1_edges[-1])
            end2 = _find_end_restrictive_constraint(cset2, p2_edges[-1])

            cand_constraints = set(cset1) | set(cset2)
            if end1 is not None:
                cand_constraints.add(end1)
            if end2 is not None:
                cand_constraints.add(end2)

            candidates.append(Candidate('III', cand_constraints, {
                'source': s,
                'sink': t,
                'path1': p1,
                'path2': p2,
                'p1_edges': p1_edges,
                'p2_edges': p2_edges,
            }))

    return _dedup_candidates(candidates)


def _index_of(trace: List[str], event: str) -> Optional[int]:
    try:
        return trace.index(event)
    except ValueError:
        return None


def _satisfies_constraint(trace: List[str], c: DeclareConstraint) -> bool:
    if c.template == 'Existence':
        return c.activate in trace
    if c.template == 'Init':
        return len(trace) > 0 and trace[0] == c.activate
    if c.template == 'End':
        return len(trace) > 0 and trace[-1] == c.activate
    if c.template == 'RespondedExistence':
        return True if c.activate not in trace else c.target in trace
    if c.template in {'Response', 'AlternateResponse'}:
        pos_a = [i for i, x in enumerate(trace) if x == c.activate]
        pos_b = [i for i, x in enumerate(trace) if x == c.target]
        return all(any(j > i for j in pos_b) for i in pos_a)
    if c.template in {'Precedence', 'AlternatePrecedence'}:
        pos_a = [i for i, x in enumerate(trace) if x == c.activate]
        pos_b = [i for i, x in enumerate(trace) if x == c.target]
        return all(any(i < j for i in pos_a) for j in pos_b)
    if c.template in {'Succession', 'AlternateSuccession'}:
        return (
            _satisfies_constraint(trace, DeclareConstraint('Response', c.activate, c.target))
            and _satisfies_constraint(trace, DeclareConstraint('Precedence', c.activate, c.target))
        )
    if c.template == 'CoExistence':
        return (c.activate in trace) == (c.target in trace)
    if c.template == 'NotCoExistence':
        return not (c.activate in trace and c.target in trace)
    if c.template == 'NotSuccession':
        pos_a = [i for i, x in enumerate(trace) if x == c.activate]
        pos_b = [i for i, x in enumerate(trace) if x == c.target]
        return all(not any(j > i for j in pos_b) for i in pos_a)
    if c.template == 'NotChainSuccession':
        for i in range(len(trace) - 1):
            if trace[i] == c.activate and trace[i + 1] == c.target:
                return False
        return True
    return True


def _insert_max(trace: List[str], activate: str, target: str, c: DeclareConstraint) -> List[str]:
    if target in trace:
        return trace
    fam = family(c)
    if fam in {'Response', 'Succession', 'RespondedExistence', 'CoExistence'}:
        trace.append(target)
    elif fam == 'Precedence':
        idx = _index_of(trace, activate)
        trace.insert(0 if idx is None else idx, target)
    else:
        trace.append(target)
    return trace


def _insert_min(trace: List[str], activate: str, target: str, c: DeclareConstraint) -> List[str]:
    if target in trace:
        return trace
    fam = family(c)
    if fam in {'Response', 'Succession', 'RespondedExistence', 'CoExistence'}:
        idx = _index_of(trace, activate)
        if idx is None:
            trace.append(target)
        else:
            trace.insert(idx + 1, target)
    elif fam == 'Precedence':
        trace.insert(0, target)
    else:
        trace.append(target)
    return trace

def _place_event_extreme(trace: List[str], event: Optional[str], principle: str) -> List[str]:
    if event is None or event in trace:
        return trace
    if principle == 'min':
        trace.insert(0, event)
    else:
        trace.append(event)
    return trace


def _apply_constraint_for_redundancy(
    trace: List[str],
    c: DeclareConstraint,
    principle: str,
) -> List[str]:
    if c.template == 'Existence':
        return _place_event_extreme(trace, c.activate, principle)

    if c.is_binary() and is_obligatory(c):
        if principle == 'min':
            return _insert_min(trace, c.activate, c.target, c)
        return _insert_max(trace, c.activate, c.target, c)

    return trace


def _seed_trace_for_redundancy(
    candidate: RedundancyCandidate,
    principle: str,
) -> List[str]:
    inspected = candidate.inspected

    if candidate.candidate_type == 'restrictive_cycle':
        # Для цикла явно рассматриваем два экстремальных порядка появления a и b.
        if principle == 'min':
            return [inspected.target, inspected.activate]
        return [inspected.activate, inspected.target]

    trace: List[str] = []
    start = candidate.meta.get('start')

    if start is not None and start != TOP:
        trace.append(start)

    if inspected.activate is not None and inspected.activate not in trace:
        trace = _place_event_extreme(trace, inspected.activate, principle)

    return trace


def _build_redundancy_trace(
    candidate: RedundancyCandidate,
    principle: str,
) -> List[str]:
    trace = _seed_trace_for_redundancy(candidate, principle)
    inspected = candidate.inspected

    if candidate.candidate_type == 'obligatory_path':
        to_apply = [
            c for c in candidate.path_constraints
            if c.template == 'Existence' or is_obligatory(c)
        ]
        for c in to_apply:
            trace = _apply_constraint_for_redundancy(trace, c, principle)
        return trace

    if candidate.candidate_type == 'restrictive_path':
        to_apply = [
            c for c in candidate.path_constraints
            if c != candidate.tail_constraint and (c.template == 'Existence' or is_obligatory(c))
        ]
        for c in to_apply:
            trace = _apply_constraint_for_redundancy(trace, c, principle)

        # Для restrictive-path целевое событие b пробуем вставить в экстремальную позицию.
        trace = _place_event_extreme(trace, inspected.target, principle)
        return trace

    if candidate.candidate_type == 'restrictive_cycle':
        to_apply = [
            c for c in candidate.path_constraints
            if c != inspected and (c.template == 'Existence' or is_obligatory(c))
        ]
        for c in to_apply:
            trace = _apply_constraint_for_redundancy(trace, c, principle)
        return trace

    return trace


def verify_redundancy(
    candidate: RedundancyCandidate,
) -> Tuple[bool, List[str], List[str]]:
    sigma_min = _build_redundancy_trace(candidate, 'min')
    if not _satisfies_constraint(sigma_min, candidate.inspected):
        return False, sigma_min, []

    sigma_max = _build_redundancy_trace(candidate, 'max')
    if not _satisfies_constraint(sigma_max, candidate.inspected):
        return False, sigma_min, sigma_max

    return True, sigma_min, sigma_max

def check_constraint_redundancy(
    constraints: List[DeclareConstraint],
    inspected: DeclareConstraint,
) -> RedundancyCheckResult:
    candidates = find_redundancy_candidates_for_constraint(constraints, inspected)

    for cand in candidates:
        is_redundant, sigma_min, sigma_max = verify_redundancy(cand)
        if is_redundant:
            return RedundancyCheckResult(
                constraint=inspected,
                is_redundant=True,
                supporting_candidate=cand,
                sigma_min=sigma_min,
                sigma_max=sigma_max,
            )

    return RedundancyCheckResult(
        constraint=inspected,
        is_redundant=False,
    )


def find_redundant_constraints(
    constraints: List[DeclareConstraint],
) -> List[RedundancyCheckResult]:
    results: List[RedundancyCheckResult] = []

    for c in constraints:
        if is_positional(c):
            continue
        if not c.is_binary():
            continue
        result = check_constraint_redundancy(constraints, c)
        if result.is_redundant:
            results.append(result)

    return results

def verify_mis_III(candidate: Candidate) -> bool:
    p1_edges = candidate.meta['p1_edges']
    p2_edges = candidate.meta['p2_edges']
    c_map: Dict[Tuple[str, str], List[DeclareConstraint]] = defaultdict(list)

    for c in candidate.constraints:
        if c.is_binary():
            c_map[(c.activate, c.target)].append(c)

    p1_constraints = []
    p2_constraints = []
    for e in p1_edges:
        p1_constraints.extend(c_map.get(e, []))
    for e in p2_edges:
        p2_constraints.extend(c_map.get(e, []))

    end1 = _find_end_restrictive_constraint(p1_constraints, p1_edges[-1]) if p1_edges else None
    end2 = _find_end_restrictive_constraint(p2_constraints, p2_edges[-1]) if p2_edges else None

    if (end1 is not None) and (end2 is not None):
        return False
    if (end1 is None) and (end2 is None):
        return False

    if end1 is not None:
        p1_edges, p2_edges = p2_edges, p1_edges
        end2 = end1

    a = p1_edges[0][0]
    trace = [a]

    for e in p1_edges[:-1]:
        oblig = [c for c in c_map.get(e, []) if is_obligatory(c)]
        if oblig:
            trace = _insert_max(trace, oblig[0].activate, oblig[0].target, oblig[0])

    if p1_edges:
        oblig = [c for c in c_map.get(p1_edges[-1], []) if is_obligatory(c)]
        if oblig:
            trace = _insert_max(trace, oblig[0].activate, oblig[0].target, oblig[0])

    for e in p2_edges[:-1]:
        oblig = [c for c in c_map.get(e, []) if is_obligatory(c)]
        if oblig:
            trace = _insert_min(trace, oblig[0].activate, oblig[0].target, oblig[0])

    restrictive = end2
    if restrictive is None:
        return False

    if restrictive.template == 'NotCoExistence':
        return restrictive.activate in trace and restrictive.target in trace

    return not _satisfies_constraint(trace, restrictive)


def _ordered_constraints_along_predcycle(candidate: Candidate) -> Tuple[List[DeclareConstraint], List[DeclareConstraint]]:
    pred_vertex_path = candidate.meta.get('pred_vertex_path', [])
    cycle_nodes = set(candidate.meta.get('cycle_nodes', set()))
    cset = list(candidate.constraints)

    edge_to_constraints: Dict[Tuple[str, str], List[DeclareConstraint]] = defaultdict(list)
    for c in cset:
        if c.is_binary():
            edge_to_constraints[(c.activate, c.target)].append(c)

    pred_constraints: List[DeclareConstraint] = []
    if len(pred_vertex_path) >= 2:
        for i in range(len(pred_vertex_path) - 1):
            e = (pred_vertex_path[i], pred_vertex_path[i + 1])
            if edge_to_constraints.get(e):
                pred_constraints.append(edge_to_constraints[e][0])

    cycle_constraints = [c for c in cset if c.is_binary() and c.activate in cycle_nodes and c.target in cycle_nodes]
    cycle_constraints.sort(key=lambda c: (str(c.activate), str(c.target), c.template))
    return pred_constraints, cycle_constraints


def verify_mis_II(candidate: Candidate) -> bool:
    pred_constraints, cycle_constraints = _ordered_constraints_along_predcycle(candidate)
    all_constraints = list(candidate.constraints)
    restrictive = [c for c in all_constraints if is_restrictive(c)]
    entry_vertex = candidate.meta.get('entry_vertex')

    if len(restrictive) > 1:
        return False
    if len(restrictive) == 1 and restrictive[0].target != entry_vertex:
        return False

    if len(restrictive) == 0:
        fams = {family(c) for c in all_constraints if is_obligatory(c)}
        if fams == {'Response'}:
            return True
        if fams == {'Precedence'}:
            return True
        if any(c.template == 'RespondedExistence' for c in all_constraints):
            return False
        return False

    rc = restrictive[0]
    start = pred_constraints[0].activate if pred_constraints else entry_vertex
    if start is None:
        return False

    trace = [start]
    seen = {start}

    for c in pred_constraints:
        if c.target in seen:
            continue
        trace = _insert_max(trace, c.activate, c.target, c)
        seen.add(c.target)

    for c in cycle_constraints:
        if c.target in seen:
            if not _satisfies_constraint(trace, c):
                return True
            break
        trace = _insert_min(trace, c.activate, c.target, c)
        seen.add(c.target)

    return not _satisfies_constraint(trace, rc)


def serialize_mis(mis: Set[DeclareConstraint]) -> List[str]:
    return sorted(str(c) for c in mis)


def write_mis_snapshot(mis_list: List[Set[DeclareConstraint]], log_dir: Path, iteration: int) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    out = log_dir / f"iteration_{iteration:03d}_mis.txt"
    with out.open('w', encoding='utf-8') as f:
        f.write(f"Iteration: {iteration}\n")
        f.write(f"MIS count: {len(mis_list)}\n\n")
        for idx, mis in enumerate(mis_list, start=1):
            f.write(f"MIS #{idx} (size={len(mis)}):\n")
            for line in serialize_mis(mis):
                f.write(f"  - {line}\n")
            f.write("\n")

def write_redundancy_snapshot(results: List[RedundancyCheckResult], log_dir: Path) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    out = log_dir / "redundant_constraints.txt"

    with out.open('w', encoding='utf-8') as f:
        f.write(f"Redundant constraints count: {len(results)}\n\n")

        for idx, res in enumerate(results, start=1):
            f.write(f"Redundant #{idx}: {res.constraint}\n")

            if res.supporting_candidate is not None:
                f.write(f"  candidate_type: {res.supporting_candidate.candidate_type}\n")
                f.write(f"  path_vertices: {' -> '.join(res.supporting_candidate.path_vertices)}\n")
                if res.supporting_candidate.path_constraints:
                    f.write("  supporting_constraints:\n")
                    for c in res.supporting_candidate.path_constraints:
                        f.write(f"    - {c}\n")

            if res.sigma_min:
                f.write(f"  sigma_min: {res.sigma_min}\n")
            if res.sigma_max:
                f.write(f"  sigma_max: {res.sigma_max}\n")

            f.write("\n")

class MISDetector:
    def __init__(self, constraints: List[DeclareConstraint]):
        self.original_constraints = list(constraints)

    def find_all_mis(self) -> List[Set[DeclareConstraint]]:
        all_mis: List[Set[DeclareConstraint]] = []

        type_I = find_type_I_candidates(self.original_constraints)
        normalized_constraints = self.original_constraints

        if type_I:
            for cand in type_I:
                ok, _, _ = verify_mis_I(cand, self.original_constraints)
                if ok:
                    all_mis.append(set(cand.constraints))

        status, Kb, _ = normalize_position_part(self.original_constraints)
        if status != 'Conflict' and Kb is not None:
            normalized_constraints = Kb

        for cand in find_type_II_candidates(normalized_constraints):
            if verify_mis_II(cand):
                all_mis.append(set(cand.constraints))

        for cand in find_type_III_candidates(normalized_constraints):
            if verify_mis_III(cand):
                all_mis.append(set(cand.constraints))

        return self._minimalize_mis(all_mis)

    @staticmethod
    def _minimalize_mis(mis_list: List[Set[DeclareConstraint]]) -> List[Set[DeclareConstraint]]:
        uniq = []
        seen = set()
        for m in mis_list:
            key = tuple(sorted(str(c) for c in m))
            if key in seen:
                continue
            seen.add(key)
            uniq.append(m)

        uniq.sort(key=len)
        minimal = []
        for m in uniq:
            if any(other.issubset(m) for other in minimal):
                continue
            minimal.append(m)
        return minimal


def compute_culpability(mis_list: List[Set[DeclareConstraint]]) -> Dict[DeclareConstraint, int]:
    culp = Counter()
    for mis in mis_list:
        for c in mis:
            culp[c] += 1
    return dict(culp)


def choose_constraint_to_delete(culp: Dict[DeclareConstraint, int]) -> Tuple[DeclareConstraint, int]:
    max_score = max(culp.values())
    top_constraints = [c for c, s in culp.items() if s == max_score]

    negative = [c for c in top_constraints if c.is_negative()]
    if negative:
        pool = negative
    else:
        obligatory = [c for c in top_constraints if is_obligatory(c)]
        pool = obligatory if obligatory else top_constraints

    chosen = min(pool, key=lambda c: (c.support, c.confidence, str(c)))
    return chosen, max_score


def resolve_inconsistencies_stepwise(
    constraints: List[DeclareConstraint],
    mis_log_dir: Path,
    max_iterations: int = 1000
) -> Tuple[List[DeclareConstraint], List[DeclareConstraint]]:
    remaining = list(constraints)
    deleted: List[DeclareConstraint] = []

    for iteration in range(max_iterations):
        detector = MISDetector(remaining)
        mis_list = detector.find_all_mis()

        if not mis_list:
            logger.info(f"✓ Согласованность достигнута за {iteration} итераций")
            break

        write_mis_snapshot(mis_list, mis_log_dir, iteration + 1)

        culp = compute_culpability(mis_list)
        if not culp:
            logger.warning("MIS найдены, но culpability пуста")
            break

        chosen, score = choose_constraint_to_delete(culp)

        if chosen not in remaining:
            logger.warning("Выбранное ограничение уже отсутствует в remaining")
            break

        remaining.remove(chosen)
        deleted.append(chosen)

        logger.info(
            f"Итерация {iteration + 1}: удалено {chosen} "
            f"(C#={score}, type={'negative' if chosen.is_negative() else 'obligatory' if is_obligatory(chosen) else 'other'}, "
            f"supp={chosen.support:.3f}, conf={chosen.confidence:.3f}); "
            f"осталось {len(remaining)} ограничений, MIS={len(mis_list)}"
        )

    return remaining, deleted


def run_experiment(
    log_name: str,
    minerful_output: str,
    support_factors: List[float],
    output_dir: Path
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    inconsistency_results = []
    redundancy_results = []

    all_constraints = parse_minerful_output(minerful_output, min_support=0.0)
    logger.info(f"Всего загружено {len(all_constraints)} ограничений для {log_name}")

    mis_root = output_dir / "mis_logs"
    redundancy_root = output_dir / "redundancy_logs"

    for support in support_factors:
        filtered = [c for c in all_constraints if c.support >= support]
        if not filtered:
            logger.warning(f"Нет ограничений с support >= {support}")
            continue

        support_tag = str(support).replace('.', '')

        # --- Этап 1: несогласованность ---
        incons_start_ns = time.perf_counter_ns()

        detector = MISDetector(filtered)
        mis_list = detector.find_all_mis()

        mis_log_dir = mis_root / f"{log_name}_s{support_tag}"
        resolved, deleted = resolve_inconsistencies_stepwise(
            filtered,
            mis_log_dir=mis_log_dir
        )

        incons_elapsed_ms = (time.perf_counter_ns() - incons_start_ns) / 1_000_000.0

        inconsistency_results.append({
            'Dataset': log_name,
            'Support': support,
            'Initial_Constraints': len(filtered),
            'Initial_MIS': len(mis_list),
            'Deleted_Constraints': len(deleted),
            'Final_Constraints': len(resolved),
            'Information_Loss_Pct': round(len(deleted) / len(filtered) * 100, 2) if filtered else 0.0,
            'Runtime_ms': round(incons_elapsed_ms, 1),
        })

        logger.info(
            f"[Inconsistency] {log_name} support={support:.0%}: "
            f"constraints={len(filtered)}, MIS={len(mis_list)}, "
            f"deleted={len(deleted)}, final={len(resolved)}, "
            f"runtime={incons_elapsed_ms:.1f} ms"
        )

        # --- Этап 2: избыточность ---
        red_start_ns = time.perf_counter_ns()

        redundant_found = find_redundant_constraints(resolved)

        red_log_dir = redundancy_root / f"{log_name}_s{support_tag}"
        write_redundancy_snapshot(redundant_found, red_log_dir)

        red_elapsed_ms = (time.perf_counter_ns() - red_start_ns) / 1_000_000.0

        redundancy_results.append({
            'Dataset': log_name,
            'Support': support,
            'Constraints_After_Consistency': len(resolved),
            'Redundant_Constraints': len(redundant_found),
            'Redundancy_Loss_Pct': round(len(redundant_found) / len(resolved) * 100, 2) if resolved else 0.0,
            'Runtime_ms': round(red_elapsed_ms, 1),
        })

        logger.info(
            f"[Redundancy] {log_name} support={support:.0%}: "
            f"constraints_after_fix={len(resolved)}, redundant={len(redundant_found)}, "
            f"runtime={red_elapsed_ms:.1f} ms"
        )

    return pd.DataFrame(inconsistency_results), pd.DataFrame(redundancy_results)


def format_inconsistency_table(df: pd.DataFrame) -> str:
    headers = ["Dataset", "Support", "#Constraints", "#MIS", "#Deleted", "Info Loss", "Runtime (ms)"]
    rows = []

    for _, row in df.iterrows():
        rows.append([
            str(row['Dataset']),
            f"{row['Support']:.0%}",
            str(int(row['Initial_Constraints'])),
            str(int(row['Initial_MIS'])),
            str(int(row['Deleted_Constraints'])),
            f"{row['Information_Loss_Pct']:.2f}%",
            f"{row['Runtime_ms']:.1f}",
        ])

    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))

    def fmt_row(cells: List[str]) -> str:
        return "| " + " | ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)) + " |"

    sep = "|-" + "-|-".join("-" * w for w in widths) + "-|"

    lines = [
        "### Результаты анализа несогласованности",
        "",
        fmt_row(headers),
        sep,
    ]
    for r in rows:
        lines.append(fmt_row(r))
    return "\n".join(lines)


def format_redundancy_table(df: pd.DataFrame) -> str:
    headers = ["Dataset", "Support", "#Constraints(after fix)", "#Redundant", "Redundancy Loss", "Runtime (ms)"]
    rows = []

    for _, row in df.iterrows():
        rows.append([
            str(row['Dataset']),
            f"{row['Support']:.0%}",
            str(int(row['Constraints_After_Consistency'])),
            str(int(row['Redundant_Constraints'])),
            f"{row['Redundancy_Loss_Pct']:.2f}%",
            f"{row['Runtime_ms']:.1f}",
        ])

    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))

    def fmt_row(cells: List[str]) -> str:
        return "| " + " | ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)) + " |"

    sep = "|-" + "-|-".join("-" * w for w in widths) + "-|"

    lines = [
        "### Результаты анализа избыточности",
        "",
        fmt_row(headers),
        sep,
    ]
    for r in rows:
        lines.append(fmt_row(r))
    return "\n".join(lines)


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description='Анализ согласованности и избыточности декларативных моделей')
    parser.add_argument('--log', type=str, required=True, help='Имя датасета')
    parser.add_argument('--input', type=str, required=True, help='Путь к txt-файлу MINERful')
    parser.add_argument('--output', type=str, default='./output/analysis', help='Папка для результатов')
    parser.add_argument('--supports', type=float, nargs='+', default=[0.75, 0.85, 0.95], help='Список support-порогов')

    args = parser.parse_args()
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    incons_df, red_df = run_experiment(args.log, args.input, args.supports, output_dir)

    incons_df.to_csv(output_dir / f"{args.log}_inconsistency_results.csv", index=False)
    red_df.to_csv(output_dir / f"{args.log}_redundancy_results.csv", index=False)

    incons_table_text = format_inconsistency_table(incons_df)
    red_table_text = format_redundancy_table(red_df)

    with open(output_dir / f"{args.log}_inconsistency_table.md", 'w', encoding='utf-8') as f:
        f.write(incons_table_text)
    with open(output_dir / f"{args.log}_inconsistency_table.txt", 'w', encoding='utf-8') as f:
        f.write(incons_table_text)

    with open(output_dir / f"{args.log}_redundancy_table.md", 'w', encoding='utf-8') as f:
        f.write(red_table_text)
    with open(output_dir / f"{args.log}_redundancy_table.txt", 'w', encoding='utf-8') as f:
        f.write(red_table_text)

    print(f"\nРезультаты сохранены в {output_dir}/")
    print()
    print(incons_table_text)
    print()
    print(red_table_text)
    print(f"\nЛоги MIS сохранены в {output_dir / 'mis_logs'}")
    print(f"\nЛоги redundancy сохранены в {output_dir / 'redundancy_logs'}")


if __name__ == '__main__':
    main()
