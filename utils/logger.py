import logging
import sys

def setup_logger(verbose=False):
    level = logging.DEBUG if verbose else logging.INFO
    logger = logging.getLogger("websec")
    logger.setLevel(level)
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(level)
    fmt = logging.Formatter("[%(levelname)s] %(message)s")
    handler.setFormatter(fmt)
    logger.addHandler(handler)
    return logger
