import server

import pytest

@pytest.fixture
def client():
    server.app.config['TESTING'] = True

    with server.app.test_client() as client:
        yield client

def test_empty_db(client):
    pass
    print("hello")
