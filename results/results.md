# Results

## Test set: 20 accounts, 95 planted exposed identities

| Method | Paths found | False paths | Avg stealth cost | Nodes expanded | Time |
|---|---|---|---|---|---|
| Basic admin audit (baseline) | 0 / 95 | 0 | — | — | 0.0 ms |
| Risky-permission grep (baseline) | 95 / 95 | 215 | — | — | 3.7 ms |
| BFS | 95 / 95 | 0 | 5.96 | 944 | 1.0 ms |
| UCS | 95 / 95 | 0 | 5.88 | 951 | 1.2 ms |
| A* | 95 / 95 | 0 | 5.88 | 333 | 1.0 ms |
| MDP attacker | 28 / 95 | 0 | 2.79 | — | 1.6 ms |

* BFS picked a louder route than UCS for 5 of 95 exposed identities.
* A* matched UCS's optimal stealth cost for 95 of 95 (it should be all: the heuristic is admissible).
* The MDP attacker would actually attack from 28 of 95 exposed identities; the rest are too risky to be worth it.

## One fix

* smartfix's single best fix blocked **56%** of exposed identities; a random candidate permission blocked 16%.
* Following the full fix plan left **0** identities exposed across all 20 accounts (average plan length 2.5).

| Account | Exposed | Best fix blocks | Random fix blocks (avg) | Plan length | Left after plan |
|---|---|---|---|---|---|
| t01 | 1 | 0 | 0.0 | 2 | 0 |
| t02 | 5 | 2 | 0.7 | 4 | 0 |
| t03 | 5 | 2 | 0.6 | 4 | 0 |
| t04 | 1 | 0 | 0.0 | 2 | 0 |
| t05 | 4 | 3 | 0.7 | 2 | 0 |
| t06 | 1 | 1 | 0.4 | 1 | 0 |
| t07 | 5 | 2 | 0.4 | 3 | 0 |
| t08 | 6 | 3 | 0.5 | 4 | 0 |
| t09 | 3 | 3 | 0.6 | 1 | 0 |
| t10 | 10 | 4 | 1.3 | 3 | 0 |
| t11 | 8 | 4 | 2.1 | 2 | 0 |
| t12 | 3 | 3 | 0.9 | 1 | 0 |
| t13 | 4 | 2 | 0.5 | 3 | 0 |
| t14 | 2 | 1 | 0.1 | 2 | 0 |
| t15 | 3 | 1 | 0.2 | 3 | 0 |
| t16 | 10 | 7 | 1.9 | 3 | 0 |
| t17 | 9 | 6 | 1.9 | 3 | 0 |
| t18 | 9 | 5 | 0.9 | 3 | 0 |
| t19 | 4 | 2 | 0.7 | 3 | 0 |
| t20 | 2 | 2 | 0.6 | 1 | 0 |

## Scale (every identity searched once)

| Identities | Edges | BFS expanded | UCS expanded | A* expanded | BFS ms | UCS ms | A* ms |
|---|---|---|---|---|---|---|---|
| 13 | 12 | 32 | 32 | 18 | 0.0 | 0.0 | 0.0 |
| 52 | 55 | 204 | 204 | 12 | 0.1 | 0.2 | 0.1 |
| 102 | 106 | 421 | 421 | 17 | 0.2 | 0.3 | 0.1 |
| 256 | 274 | 1,312 | 1,313 | 79 | 0.7 | 1.2 | 0.3 |
| 505 | 537 | 6,843 | 6,844 | 139 | 3.5 | 5.7 | 0.6 |
| 1006 | 1088 | 14,490 | 14,492 | 268 | 7.0 | 11.7 | 1.1 |
