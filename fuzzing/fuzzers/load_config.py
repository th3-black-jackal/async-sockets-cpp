import json

def load_config(file_path, required_keys=None):
    """
    Reads configuration settings from a JSON file and returns them as variables.
    
    Args:
        file_path (str): Path to the configuration JSON file.
        required_keys (list): A list of required configurations
    
    Returns:
        dict: Dictionary of configuration values.
    """
    try:
        with open(file_path, 'r') as config_file:
            config = json.load(config_file)
        
        if required_keys:
            missing_keys = [key for key in required_keys if key not in config]
            if missing_keys:
                raise ValueError(f"Missing mandatory configuration keys: {', '.join(missing_keys)}")
        return config


    except FileNotFoundError:
        print(f"Error: Configuration file not found at {file_path}")
        return {}
    except json.JSONDecodeError as e:
        print(f"Error reading JSON file: {e}")
        return {}
