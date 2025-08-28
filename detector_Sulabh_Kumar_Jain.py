import pandas as pd
import json
import re

standalone_PII = {
    "phone": re.compile(r"^\d{10}$"),
    "aadhar": re.compile(r"^\d{12}$"),
    "passport": re.compile(r"^[A-Za-z][0-9]\d{6}$"),
    "upi_id": re.compile(r"^[\w.-]{2,}@[a-zA-Z0-9]{2,}$")
}

combinational_PII = {
    "name": None,
    "email": re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}$"),
    "address": None,
    "ip_address": re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$"),
    "device_id": None,
    "first_name": None,
    "last_name": None,
    "city": None,
    "pin_code": None
}


def convert_to_json(row_data_raw):
    row_data_json = json.loads(row_data_raw)
    return row_data_json
    # print(row_data_json)

def check_PII(row_data_json):
    # print(row_data_json)
    is_standalone_PII = 0
    is_combinational_PII = 0
    
    for key, value in row_data_json.items():
        # print(row_data_json[key])
        if key in standalone_PII and value:
            pattern = standalone_PII[key]
            # If the value is not None, meaning that regex is defined for the key
            if pattern:
                if re.fullmatch(pattern, str(value)):
                    is_standalone_PII = 1
            # key could be standalone PII, and regex is not defined for it
            else: 
                is_standalone_PII = 1

        if key in combinational_PII and value:
            pattern = combinational_PII[key]
            # If the value is not None, meaning that regex is defined for the key
            if pattern:
                if re.fullmatch(pattern, str(value)):
                    is_combinational_PII += 1
            # key could be combinational PII, and regex is not defined for it
            else:
                 is_combinational_PII += 1

    if is_standalone_PII == 1 or is_combinational_PII >= 2:
        return 1
    else:
        return 0
    
def redact_PII_information(row_data_json):
    
    for key, value in row_data_json.items():
        if key in standalone_PII:
            row_data_json[key] = "[REDACTED_PII]"
        if key in combinational_PII:
            row_data_json[key] = "[REDACTED_PII]"

    return row_data_json

if __name__ == "__main__":
    df = pd.read_csv('iscp_pii_dataset.csv')
    list_record_id = []
    list_final_output = []
    list_is_pii = []

    for index, row in df.iterrows():
        try:
            # print(row['data_json'])
            row_data_json = convert_to_json(row['data_json'])
            # print(row_data_json)
            status = check_PII(row_data_json)
            if (status):
                # print("is_pii")
                # print(index+1,":",True)
                row_data_json_redacted = redact_PII_information(row_data_json)
                is_pii = True
                list_record_id.append(row['record_id'])
                list_final_output.append(json.dumps(row_data_json_redacted))
                list_is_pii.append(is_pii)
            else:
                # print("no")
                # print(index+1,":", False)
                is_pii = False
                list_record_id.append(row['record_id'])
                list_final_output.append(json.dumps(row_data_json))
                list_is_pii.append(is_pii)

        except json.JSONDecodeError:
            print(f"Skipping invalid JSON after the row: {row_data_json}")
    
     # Create output DataFrame
    output_df = pd.DataFrame({
        "record_id": list_record_id,
        "redacted_data_json": list_final_output,
        "is_pii": list_is_pii
    })

    # Save CSV
    output_df.to_csv('redacted_output_Sulabh_Kumar_Jain.csv', index=False)