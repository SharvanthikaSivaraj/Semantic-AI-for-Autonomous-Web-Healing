| Bug ID  | Route            | Category      | Exception/Symptom       |
|---------|------------------|---------------|--------------------------|
| BUG-01  | /products        | validation    | KeyError                |
| BUG-02  | /orders          | validation    | AttributeError/Integrity|
| BUG-03  | /orders/{id}     | null_handling | AttributeError           |
| BUG-04  | /report          | off_by_one    | Logic error (undercount)|
| BUG-05  | /health-check    | timeout       | ReadTimeout / hang       |
