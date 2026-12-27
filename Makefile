.PHONY: test eval site serve

test:
	python3 -m pytest -q

eval:
	# Fit before scoring, not after. The fit reads only the cached evidence, and the
	# score cache is keyed on the engine fingerprint, which includes the weights
	# file: scoring first and refitting afterwards leaves every cached row tagged
	# with the previous model, and the report step then finds an empty cache.
	python3 scripts/fit_weights.py --scores eval/results/scores.jsonl --out phishscope/weights.json
	python3 scripts/score_pack.py --pack data/pack --cache eval/results/scores.jsonl
	python3 scripts/report_eval.py
	python3 scripts/cross_corpus.py
	python3 scripts/calibration.py --neutralise

site:
	python3 scripts/build_site.py --pack data/pack --site web/static

serve:
	python3 -m http.server 8000 --directory web/static
