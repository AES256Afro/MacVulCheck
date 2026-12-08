"""MacVulCheck - macOS vulnerability, virus and malware checker with a fix matrix."""
__version__ = "1.0.1"


def plural(n, word, many=None):
    """'1 product', '11 products'; pass many for irregular words."""
    return '%d %s' % (n, word if n == 1 else many or word + 's')
