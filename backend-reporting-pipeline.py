import pandas as pd
import numpy as np
import hashlib
import os
from enum import Enum

# Define user roles for access control
class UserRole(Enum):
    ADMIN = "admin"
    EXECUTIVE = "executive"
    DEPT_MGR = "dept_mgr"
    CLINICAL = "clinical"
    AUDITOR = "auditor"

def ingest_raw_data(file_path: str) -> pd.DataFrame:
    """Ingest raw data safely."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File {file_path} does not exist.")
    
    # Read Excel or CSV, explicitly map known junk string placeholders to NaN
    na_identifiers = ['?', 'N/A', 'none', 'NONE', 'na', ' ', '']

    if file_path.endswith('.xlsx') or file_path.endswith('.xls'):
        df = pd.read_excel(file_path, keep_default_na=True, na_values=na_identifiers)
    else:
        df = pd.read_csv(file_path, keep_default_na=True, na_values=na_identifiers)
    
    return df

def role_based_access_control(user_role: UserRole, data: pd.DataFrame) -> pd.DataFrame:
    """Filter PHI data based on user role."""
    PERMISSIONS = {
        UserRole.ADMIN: data.columns.tolist(),  # Full access
        UserRole.EXECUTIVE: [col for col in data.columns if col not in ['Patient Name', 'MRN', 'SSN', 'DOB']],  # No direct PHI
        UserRole.DEPT_MGR: [col for col in data.columns if col not in ['Patient Name', 'SSN', 'DOB']],  # No direct PHI or full DOB
        UserRole.CLINICAL: data.columns.tolist(),  # Full access for clinical staff
        UserRole.AUDITOR: [col for col in data.columns if col not in ['Patient Name', 'SSN', 'DOB']]  # No direct PHI
    }

# Patient Scheduling