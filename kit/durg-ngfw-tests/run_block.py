"""run_block.py MODULE START_MARK END_MARK - run one test block of a module (re-test of a single case)."""
import sys, importlib
mod = importlib.import_module(sys.argv[1])
src = open(sys.argv[1] + '.py').read()
blk = src[src.index(sys.argv[2]):src.index(sys.argv[3])]
exec("def _f():\n    res = {}\n" + blk, mod.__dict__)
mod._f()
