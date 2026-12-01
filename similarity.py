def edit_distance(a: str, b: str) -> int:
    """Minimum number of single-letter insertions, deletions or replacements
    needed to turn `a` into `b` (Levenshtein distance).

    d[i][j] = distance between the first i letters of a and the first j letters of b.
    """
    m, n = len(a), len(b)
    d = [[0] * (n + 1) for _ in range(m + 1)]

    for i in range(m + 1):
        d[i][0] = i          # delete all i letters
    for j in range(n + 1):
        d[0][j] = j          # insert all j letters

    for i in range(1, m + 1):
        for j in range(1, n + 1):
            if a[i - 1] == b[j - 1]:
                d[i][j] = d[i - 1][j - 1]          # same letter: nothing to do
            else:
                d[i][j] = 1 + min(
                    d[i - 1][j],      # delete a's letter     (cell above)
                    d[i][j - 1],      # insert b's letter     (cell to the left)
                    d[i - 1][j - 1],  # replace a's letter    (cell up-left)
                )
    return d[m][n]
