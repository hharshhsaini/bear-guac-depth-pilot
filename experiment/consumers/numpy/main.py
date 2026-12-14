# Same job as the Mohu consumer: make an array and do arithmetic on it.
import numpy as np
print((np.arange(6).reshape(2, 3) * 2).sum())
