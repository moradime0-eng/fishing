import pytest

from phishguard.detector import CombinedDetector, MLDetector, RuleBasedDetector
from phishguard.evaluation import split_dataset
from phishguard.simulator import generate_dataset


@pytest.fixture(scope="session")
def dataset():
    return generate_dataset()


@pytest.fixture(scope="session")
def grouped_split(dataset):
    return split_dataset(dataset, test_size=0.25, random_state=42)


@pytest.fixture(scope="session")
def detector(grouped_split):
    train, _test = grouped_split
    ml = MLDetector().fit(train)
    return CombinedDetector(RuleBasedDetector(), ml)
