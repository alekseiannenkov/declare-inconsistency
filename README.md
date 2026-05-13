# Declare Inconsistency Analysis

This repository contains a research prototype for analyzing inconsistency and redundancy in Declare process models mined from event logs.

The implementation was developed as part of a research project on graph-based analysis of declarative process models. The main idea is to represent Declare constraints as graph structures and to search for structural inconsistency witnesses instead of enumerating all subsets of constraints.

## Repository structure

```text
.
├── MINERful/
├── analyze_declare_models.py
├── run_minerful.sh
├── run_script_template.txt
└── README.md
```

## MINERful setup

Model discovery is performed with MINERful.

To run `run_minerful.sh`, the MINERful repository must be located in the root directory of this repository:

```text
.
├── MINERful/
├── analyze_declare_models.py
├── run_minerful.sh
├── run_script_template.txt
└── README.md
```

The script assumes that MINERful can be accessed through this local directory. If MINERful is stored elsewhere, update the corresponding path in `run_minerful.sh`.

## Main files

### `analyze_declare_models.py`

Main prototype for graph-based analysis of Declare process models.

The script includes:

- parsing of textual MINERful output;
- representation of Declare constraints;
- classification of constraints into positional, obligatory, and restrictive templates;
- construction of directly-follows structures for positional constraints;
- construction of a task entailment graph;
- search for MIS candidates of three structural types:
  - type I: positional conflicts;
  - type II: cyclic witnesses;
  - type III: two-path witnesses;
- verification of MIS candidates;
- iterative inconsistency repair based on culpability;
- redundancy analysis over the repaired consistent model;
- export of experimental results.

### `run_minerful.sh`

Shell script for running MINERful and generating mined Declare models from event logs.

### `run_script_template.txt`

Template with example commands for running the analysis pipeline.

## Input data

The analysis scripts expect textual output produced by MINERful.

A typical input file contains discovered Declare constraints together with quality measures such as support, confidence, and coverage.

The parser extracts Declare templates and their parameters from MINERful output and converts them into internal constraint objects.

## Running model discovery

Before running model discovery, make sure that the MINERful repository is located in the root directory:

```text
./MINERful/
```

Then run:

```bash
bash run_minerful.sh
```

The script should generate mined Declare models from the selected event logs. Input paths, output paths, and discovery parameters are configured inside `run_minerful.sh`.

## Running the analysis

The main analysis script is:

```bash
python analyze_declare_models.py
```

The exact command used in experiments can be specified in `run_script_template.txt`.

Depending on the configured input and output paths, the script reads mined Declare models, detects inconsistency candidates, verifies MIS candidates, applies repair, and then performs redundancy analysis on the repaired model.

## Output

The implementation writes experimental results to the configured output directory.

The output may include:

- detected MIS candidates;
- verified MIS;
- deleted constraints during inconsistency repair;
- repaired consistent models;
- detected redundant constraints;
- summary tables with runtime and information-loss statistics.

Typical reported metrics include:

- number of initial constraints;
- number of detected MIS;
- number of deleted constraints;
- final number of constraints;
- inconsistency repair loss;
- number of redundant constraints;
- redundancy loss;
- runtime.

## Method overview

The implementation follows a graph-based approach.

First, positional constraints are analyzed through a directly-follows graph. Local conflicts in this graph correspond to type I candidates.

After positional normalization, the remaining constraints are represented as a task entailment graph. Cyclic structures define type II candidates, while pairs of distinct paths with the same source and target define type III candidates.

Each candidate is then verified by a specialized constructive procedure. Instead of building automata products, the algorithm constructs canonical traces and checks whether the critical restrictive constraint can be satisfied.

Redundancy analysis is performed after inconsistency repair. For a candidate redundant constraint, the algorithm searches for a structural explanation in the task entailment graph and verifies it by constructing extremal traces.

## Dependencies

The Python implementation uses:

```text
pandas
networkx
```

Install dependencies with:

```bash
pip install pandas networkx
```

## Notes

This repository is an experimental research prototype. The implementation is intended for reproducing and inspecting the algorithms used in the project, not as a production-ready Declare analysis framework.