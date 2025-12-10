# train_model.py
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import OneHotEncoder
import joblib
import mysql.connector
from mysql.connector import Error
from database import DB_CONFIG


def fetch_log_data():
    """Fetches all log data from the database and returns it as a Pandas DataFrame."""
    print("Connecting to the database to fetch training data...")
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        query = "SELECT log_id, timestamp, username, action, severity FROM Logs"
        df = pd.read_sql(query, conn)
        print(f"Successfully fetched {len(df)} log entries.")
        return df
    except Error as e:
        print(f"Error connecting or fetching data: {e}")
        return None
    finally:
        if 'conn' in locals() and conn.is_connected():
            conn.close()

def feature_engineering(df):
    """Converts raw log data into numerical features for the model."""
    print("Performing feature engineering...")
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df['hour_of_day'] = df['timestamp'].dt.hour
    df['day_of_week'] = df['timestamp'].dt.dayofweek
    
    categorical_cols = ['username', 'action', 'severity']
    encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
    encoded_cols = encoder.fit_transform(df[categorical_cols])
    encoded_df = pd.DataFrame(encoded_cols, columns=encoder.get_feature_names_out(categorical_cols))
    
    final_df = pd.concat([df[['hour_of_day', 'day_of_week']], encoded_df], axis=1)
    
    print("Feature engineering complete.")
    joblib.dump(encoder, 'log_encoder.joblib')
    print("Encoder saved as 'log_encoder.joblib'")
    return final_df

def train_model(X_train):
    """Trains the Isolation Forest model and saves it to a file."""
    print("Training anomaly detection model...")
    model = IsolationForest(contamination='auto', random_state=42)
    model.fit(X_train)
    joblib.dump(model, 'anomaly_detector.joblib')
    print("Model training complete. Model saved as 'anomaly_detector.joblib'")

if __name__ == '__main__':
    log_df = fetch_log_data()
    if log_df is not None and not log_df.empty:
        X_train = feature_engineering(log_df)
        train_model(X_train)
    else:
        print("No data available to train the model. Please ensure your 'Logs' table is populated.")