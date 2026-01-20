-- Installation--
1. Install dependencies

pip install -r requirements.txt

2. Run the password manager

python password_manager.py

3. Running Tests & Generating Coverage

Run test suite:

pytest


Generate coverage report (coverage.xml for Sonar):

pytest --cov=password_manager --cov-report=xml


4. Configuration
requirements.txt

Contains only the necessary packages:

cryptography

