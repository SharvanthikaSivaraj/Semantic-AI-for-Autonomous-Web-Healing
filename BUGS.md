| Bug ID  | Route            | Category      | Exception/Symptom       | Runtime signal | Static scan |
|---------|------------------|---------------|--------------------------|----------------|-------------|
| BUG-01  | /products        | validation (code smell) | **No failure**: `{...}["name"]` works and the route returns 200 | none | `raw_dict_subscript` |
| BUG-02  | /orders          | validation / null_handling | `AttributeError` on unknown product (runtime category: `null_handling`) | yes | no |
| BUG-03  | /orders/{id}     | null_handling | `AttributeError`           | yes | no |
| BUG-04  | /report          | off_by_one    | Logic error (undercount; silent)| none | `off_by_one` |
| BUG-05  | /health-check    | timeout       | ReadTimeout / hang (needs internet) | yes | `missing_timeout` |
