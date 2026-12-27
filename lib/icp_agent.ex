defmodule ICPAgent do
  @moduledoc """
  This module provides a client for the ICP protocol.

  ## Query example

  This examples uses the `get_latest_sns_version_pretty` method from the SNS-wasm system canister. It's a publicly available method, so no authentication is needed. We're generating a new wallet ad-hoc and using it to query the
  canister.

  ```elixir
  > [versions] = ICPAgent.query("qaa6y-5yaaa-aaaaa-aaafa-cai", DiodeClient.Wallet.new(), "get_latest_sns_version_pretty")
  [
    [
      {"Ledger Index",
      "2adc74fe5667f26ea4c4006309d99b1dfa71787aa43a5c168cb08ec725677996"},
      {"Governance",
      "bd936ef6bb878df87856a0b0c46034a242a88b7f1eeff5439daf6278febca6b7"},
      {"Ledger Archive",
      "f94cf1db965b7042197e5894fef54f5f413bb2ebc607ff0fb59c9d4dfd3babea"},
      {"Swap", "8313ac22d2ef0a0c1290a85b47f235cfa24ca2c96d095b8dbed5502483b9cd18"},
      {"Root", "431cb333feb3f762f742b0dea58745633a2a2ca41075e9933183d850b4ddb259"},
      {"Ledger",
      "25071c2c55ad4571293e00d8e277f442aec7aed88109743ac52df3125209ff45"}
    ]
  ]
  ```

  ## Call example

  Calls and queries both support providing arguments and types in Candid format specification. These are some examples of call structures to give a better understanding of how the types are specified.


  ```elixir
  # Generating a new private key as identity
  > wallet = DiodeClient.Wallet.new()

  # Call with passing two blobs as an argument
  > [200] = ICPAgent.call(canister_id, wallet, "test_blob_input", [:blob, :blob], ["blob_a", "blob_b"])

  # Call with passing a record as an argument
  > [3] = ICPAgent.call(canister_id, wallet, "test_record_input", [{:record, {:nat32, :nat32}}], [{1, 2}])

  # Call with passing a record with named fields as an argument
  > [3] = ICPAgent.call(canister_id, wallet, "test_named_record_input", [{:record, %{a: :nat32, b: :nat32}}], [{a: 1, b: 2}])

  # Call with passing a vector of records as an argument
  > [200] = ICPAgent.call(canister_id, wallet, "test_vec_input", [{:vec, {:record, {:blob, :blob}}}], [[{"blob_a", "blob_b"}]])
  ```

  ## Limits

  - Only secp256k1 keys are supported.
  - Did files are not supported and instead types for a call/query must be manually specified.
  """
  require Logger
  alias DiodeClient.Wallet

  def default_canister_id do
    "bkyz2-fmaaa-aaaaa-qaaaq-cai"
  end

  def default_host do
    # "http://127.0.0.1:4943"
    "https://ic0.app"
  end

  @boundary_hosts [
    "https://ic0.app",
    "https://icp0.io",
    "https://icp-api.io"
  ]

  @doc """
  Returns the list of public ICP API boundary node hosts that the agent will
  try when making API requests.
  """
  def boundary_hosts, do: @boundary_hosts

  defp normalize_origin(url) when is_binary(url), do: String.trim_trailing(url, "/")

  def host do
    System.get_env("ICP_DOMAIN", default_host())
    |> normalize_origin()
  end

  defp host_candidates do
    primary = host()
    rest = Enum.reject(@boundary_hosts, &(normalize_origin(&1) == primary))
    [primary | rest]
  end

  @http_months %{
    "Jan" => 1,
    "Feb" => 2,
    "Mar" => 3,
    "Apr" => 4,
    "May" => 5,
    "Jun" => 6,
    "Jul" => 7,
    "Aug" => 8,
    "Sep" => 9,
    "Oct" => 10,
    "Nov" => 11,
    "Dec" => 12
  }

  @http_date_regex ~r/^[A-Za-z]{3},\s+(\d{2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+GMT$/
  @expiry_error_regex ~r/Minimum allowed expiry:\s*(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+UTC/

  def status do
    fetch("/api/v2/status", %{}, method: :get)
  end

  @doc """
  Fetches the current UTC unix timestamp (seconds) from an ICP boundary node's
  HTTP `Date` header on `GET /api/v2/status`. Does not require `ingress_expiry`.
  """
  def server_time do
    server_time_with_fallback(host_candidates())
  end

  defp server_time_with_fallback([]) do
    {:error, %Req.TransportError{reason: :nxdomain}}
  end

  defp server_time_with_fallback([base | rest]) do
    case request_once(base <> "/api/v2/status", "", method: :get) do
      {:error, %Req.TransportError{reason: :nxdomain}} ->
        server_time_with_fallback(rest)

      {:ok, ret} ->
        case parse_http_date(ret.headers["date"]) do
          {:ok, unix_seconds} -> {:ok, unix_seconds}
          :error -> {:error, :invalid_date_header}
        end

      other ->
        other
    end
  end

  @doc """
  Parses an RFC 1123 / IMF-fixdate HTTP `Date` header (binary or single-element list)
  into `{:ok, unix_seconds}` or `:error`.
  """
  def parse_http_date([value]) when is_binary(value), do: parse_http_date(value)

  def parse_http_date(value) when is_binary(value) do
    with [_, day, mon, year, hour, min, sec] <- Regex.run(@http_date_regex, String.trim(value)),
         month when is_integer(month) <- Map.get(@http_months, mon),
         {:ok, date} <-
           Date.new(String.to_integer(year), month, String.to_integer(day)),
         {:ok, time} <-
           Time.new(String.to_integer(hour), String.to_integer(min), String.to_integer(sec)),
         {:ok, dt} <- DateTime.new(date, time, "Etc/UTC") do
      {:ok, DateTime.to_unix(dt, :second)}
    else
      _ -> :error
    end
  end

  def parse_http_date(_), do: :error

  @doc """
  Returns `true` when an ICP error message indicates an `ingress_expiry` rejection.
  """
  def expiry_error?(reason) when is_binary(reason) do
    String.contains?(reason, "Invalid request expiry")
  end

  def expiry_error?(_), do: false

  @doc """
  Extracts the subnet's current UTC unix timestamp (seconds) from an ICP
  `Invalid request expiry` rejection message.
  """
  def parse_expiry_error(reason) when is_binary(reason) do
    with [_, date, time] <- Regex.run(@expiry_error_regex, reason),
         {:ok, ndt} <- NaiveDateTime.from_iso8601("#{date}T#{time}"),
         {:ok, dt} <- DateTime.from_naive(ndt, "Etc/UTC") do
      {:ok, DateTime.to_unix(dt, :second)}
    else
      _ -> :error
    end
  end

  def parse_expiry_error(_), do: :error

  @doc """
  Returns the current UTC timestamp in nanoseconds using the configured
  `:icp_agent, :time_provider` callback (`fun/1` or `{module, function}`) when set,
  falling back to `System.os_time(:nanosecond)`.
  """
  def current_time_ns do
    case Application.get_env(:icp_agent, :time_provider) do
      fun when is_function(fun, 1) -> fun.(:nanosecond)
      {mod, fun} when is_atom(mod) and is_atom(fun) -> apply(mod, fun, [:nanosecond])
      _ -> System.os_time(:nanosecond)
    end
  end

  def domain_separator(name) do
    <<byte_size(name), name::binary>>
  end

  # 5 minutes in nanoseconds
  # icp accepts up to 5 minutes ingress expiry into the future.
  # we use 2.5 minutes to account for network latency and clock drift placing it in the middle of the range.
  @ingress_expiry_delta :timer.minutes(2.5) * 1_000_000

  defp sign_query(wallet, query) do
    query =
      Map.merge(query, %{
        "ingress_expiry" => trunc(current_time_ns() + @ingress_expiry_delta),
        "sender" => cbor_bytes(wallet_id(wallet))
      })

    request_id = hash_of_map(query)
    sig = wallet_sign(wallet, domain_separator("ic-request") <> request_id)

    {request_id,
     %{
       "content" => utf8_to_list(query),
       "sender_pubkey" => cbor_bytes(wallet_der(wallet)),
       "sender_sig" => cbor_bytes(sig)
     }}
  end

  def utf8_to_list(map) when is_map(map) and not is_struct(map) do
    Enum.map(map, fn {key, value} -> {key, utf8_to_list(value)} end) |> Map.new()
  end

  def utf8_to_list(list) when is_list(list) do
    Enum.map(list, &utf8_to_list/1)
  end

  def utf8_to_list({:utf8, binary}) when is_binary(binary), do: binary
  def utf8_to_list(other), do: other

  def raw_call(canister_id, wallet, method, types \\ [], args \\ []) do
    {request_id, query} =
      sign_query(wallet, %{
        "request_type" => "call",
        "canister_id" => cbor_bytes(decode_textual(canister_id)),
        "method_name" => method,
        "arg" => cbor_bytes(Candid.encode_parameters(types, args))
      })

    ret = fetch("/api/v3/canister/#{canister_id}/call", query, method: :post)
    {request_id, ret}
  end

  def call(canister_id, wallet, method, types \\ [], args \\ [], return_types \\ nil) do
    {request_id, ret} = raw_call(canister_id, wallet, method, types, args)
    process_call_return(canister_id, wallet, request_id, return_types, ret)
  end

  defp process_call_return(canister_id, wallet, request_id, return_types, ret, poll_count \\ 0) do
    case ret do
      ret = {:error, _err} ->
        ret

      {:ok, :accepted} ->
        poll_call(canister_id, wallet, request_id, return_types, poll_count)

      ret = %{"status" => "replied"} ->
        value = cbor_decode!(ret["certificate"].value).value
        tree = flatten_tree(value["tree"])

        case tree["request_status"][request_id] do
          nil ->
            {:error, {:unknown_request_status, tree}}

          %{"status" => "replied", "reply" => reply} ->
            decode_value(reply, return_types)

          # status => replied is not present when polling
          %{"reply" => reply} ->
            decode_value(reply, return_types)

          %{"status" => "rejected", "reject_message" => reject_message} ->
            {:error, {:rejected, reject_message}}

          %{"status" => nil} ->
            poll_call(canister_id, wallet, request_id, return_types, poll_count + 1)

          other ->
            {:error, {:unknown_request_status, other}}
        end

      ret ->
        Logger.error(
          "ICPAgent: call returned unexpected result: #{inspect(ret)} for request: #{inspect(request_id)}"
        )

        ret
    end
  end

  def poll_call(canister_id, wallet, request_id, return_types \\ nil, retries \\ 0) do
    if retries > 10 do
      {:error, "Call timed out"}
    else
      Process.sleep(1000)

      read_state(canister_id, wallet, [["request_status", cbor_bytes(request_id), "reply"]])
      |> case do
        ret = %{"certificate" => %{value: _value}} ->
          ret = Map.put(ret, "status", "replied")
          process_call_return(canister_id, wallet, request_id, return_types, ret)

        _ret ->
          poll_call(canister_id, wallet, request_id, return_types, retries + 1)
      end
    end
  end

  defp flatten_tree(tree) do
    do_flatten_tree(tree)
    |> List.wrap()
    |> mapify()
  end

  defp mapify(list) when is_list(list) do
    Enum.map(list, fn {key, value} -> {key, mapify(value)} end) |> Map.new()
  end

  defp mapify({key, value}), do: %{key => mapify(value)}
  defp mapify(other), do: other

  defp do_flatten_tree([1 | list]),
    do: Enum.map(list, &do_flatten_tree/1) |> Enum.reject(&is_nil/1) |> List.flatten()

  defp do_flatten_tree([2, key, values]), do: {key.value, do_flatten_tree(values)}
  defp do_flatten_tree([3, value]), do: value.value
  defp do_flatten_tree([4, _sig]), do: nil

  @doc """
  This function queries a canister using the ICP query protocol.

  # Example:

  ```elixir
  > [versions] = ICPAgent.query("qaa6y-5yaaa-aaaaa-aaafa-cai", DiodeClient.Wallet.new(), "get_latest_sns_version_pretty")
  ```
  """
  def query(canister_id, wallet, method, types \\ [], args \\ [], return_types \\ nil) do
    {_request_id, query} =
      sign_query(wallet, %{
        "request_type" => "query",
        "canister_id" => cbor_bytes(decode_textual(canister_id)),
        "method_name" => method,
        "arg" => cbor_bytes(Candid.encode_parameters(types, args))
      })

    fetch("/api/v2/canister/#{canister_id}/query", query)
    |> case do
      %{"status" => "replied", "reply" => %{"arg" => ret}} ->
        decode_value(ret.value, return_types)

      # status => replied is not present when polling
      %{"reply" => %{"arg" => ret}} ->
        decode_value(ret.value, return_types)

      %{"status" => "rejected", "reject_message" => reject_message} ->
        {:error, {:rejected, reject_message}}

      err = {:error, _error} ->
        err

      other ->
        {:error, {:unknown_request_status, other}}
    end
  end

  defp decode_value(value, types) when is_list(types) or is_nil(types) do
    case Candid.decode_parameters(value, types) do
      {ret, ""} -> ret
      {ret, rest} -> {:error, {:partial_types, ret, rest}}
    end
  end

  defp decode_value(value, type) do
    case decode_value(value, [type]) do
      [ret] -> ret
      other -> other
    end
  end

  def read_state(canister_id, wallet, paths) do
    {_request_id, query} =
      sign_query(wallet, %{
        "request_type" => "read_state",
        "paths" => paths
      })

    fetch("/api/v2/canister/#{canister_id}/read_state", query)
  end

  defp cbor_decode!(payload, metadata \\ nil) do
    case CBOR.decode(payload) do
      {:ok, decoded, ""} -> decoded
      other -> raise "Failed to decode CBOR: #{inspect({other, metadata})}}"
    end
  end

  defp fetch(path, opayload, opts \\ []) when is_binary(path) do
    now = System.os_time(:millisecond)
    payload = CBOR.encode(opayload)
    cbor_decode!(payload)
    fetch_with_fallback(host_candidates(), path, now, opayload, payload, opts)
  end

  defp fetch_with_fallback([], _path, _now, _opayload, _payload, _opts) do
    {:error, %Req.TransportError{reason: :nxdomain}}
  end

  defp fetch_with_fallback([base | rest], path, now, opayload, payload, opts) do
    url = base <> path

    case request_once(url, payload, opts) do
      {:error, %Req.TransportError{reason: :nxdomain}} ->
        fetch_with_fallback(rest, path, now, opayload, payload, opts)

      {:ok, ret} ->
        old_host = host()

        if base != old_host do
          Logger.warning("ICPAgent: Using fallback host #{base} instead of #{old_host}")
          System.put_env("ICP_DOMAIN", base)
        end

        process_response({:ok, ret}, now, opayload["content"]["method_name"] || "", payload, path)

      other ->
        other
    end
  end

  defp request_once(url, payload, opts) do
    # ICP native timeout is 20 seconds, we use 30 seconds to account for network latency and clock drift
    timeout = 30_000
    method = opts[:method] || :post
    retry = opts[:retry] || :transient

    req_opts = [
      url: url,
      method: method,
      retry: retry,
      receive_timeout: timeout,
      # Mint's default TCP/SSL connect timeout is already 30_000 ms.
      # Passing connect_options causes Req to bypass Req.Finch and call
      # DynamicSupervisor.start_child(Req.FinchSupervisor, ...) on every request.
      headers: [content_type: "application/cbor"]
    ]

    case method do
      :get -> Req.new(req_opts)
      :post -> Req.new([body: payload] ++ req_opts)
    end
    |> Req.request()
  end

  defp process_response({:ok, ret}, now, method, payload, path) do
    p1 = System.os_time(:millisecond)

    if print_requests?() do
      IO.puts("POST #{method} #{path} (#{byte_size(payload)} bytes request)")
    end

    p2 = System.os_time(:millisecond)

    if print_requests?() do
      IO.puts(
        "POST latency: #{p2 - now}ms http: #{p1 - now}ms (#{byte_size(ret.body)} bytes response)"
      )

      IO.puts("")
    end

    cond do
      ret.status == 202 ->
        {:ok, :accepted}

      ret.status >= 300 or ret.status < 200 or String.starts_with?(ret.body, "error:") or
        String.starts_with?(ret.body, "Message did not complete") or
          ret.headers["content-type"] == ["text/plain; charset=utf-8"] ->
        {:error, ret.body}

      true ->
        cbor_decode!(ret.body, ret).value
    end
  end

  def print_requests? do
    System.get_env("ICP_PRINT_REQUESTS", "false") == "true"
  end

  @doc """
  Implementation of the ICP hash function. It is in the ICP docs usually referred to as `H()`.

  https://internetcomputer.org/docs/current/references/ic-interface-spec
  """
  def h([]), do: :crypto.hash(:sha256, "")
  def h(list) when is_list(list), do: :crypto.hash(:sha256, Enum.map_join(list, &h/1))
  def h(number) when is_integer(number), do: h(LEB128.encode_unsigned(number))
  def h(%CBOR.Tag{tag: :bytes, value: data}), do: h(data)
  def h({:utf8, data}) when is_binary(data), do: h(data)
  def h(data) when is_binary(data), do: :crypto.hash(:sha256, data)

  @doc """
  Implementation of the ICP hash function for a map. It is in the ICP docs usually referred to as `hash_of_map`.

  https://internetcomputer.org/docs/current/references/ic-interface-spec#request-id
  """
  def hash_of_map(map) do
    map
    |> Enum.map(fn {key, value} ->
      h(key) <> h(value)
    end)
    |> Enum.sort()
    |> Enum.join("")
    |> h()
  end

  @doc """
  This function converts a DiodeClient.Wallet.t() into a binary representation of the public ICP Principal identifier.

  https://internetcomputer.org/docs/current/references/ic-interface-spec#id-classes
  """
  def wallet_id(wallet) do
    :crypto.hash(:sha224, wallet_der(wallet)) <> <<2>>
  end

  @doc """
  This function computes the CRC32 checksum of a binary.
  """
  def crc32(data) do
    <<:erlang.crc32(data)::size(32)>>
  end

  @doc """
  This function converts a DiodeClient.Wallet.t() into a textual representation of the public ICP Principal identifier.
  """
  def wallet_textual(wallet) do
    wallet_id(wallet)
    |> encode_textual()
  end

  def encode_textual(id) do
    Base.encode32(crc32(id) <> id, case: :lower, padding: false)
    |> String.to_charlist()
    |> Enum.chunk_every(5)
    |> Enum.join("-")
  end

  @doc """
  This function signs a binary with a DiodeClient.Wallet.t() using the secp256k1 algorithm and the ICP signing scheme.
  """
  def wallet_sign(wallet, data) do
    <<_recovery, rest::binary>> = DiodeClient.Secp256k1.sign(Wallet.privkey!(wallet), data, :sha)
    rest
  end

  @doc """
  This function converts a DiodeClient.Wallet.t() into a DER encoded binary representation of the public key.

  The DER encoded binary representation is the canonical form as used by the ICP in various protocol interactions.
  """
  def wallet_der(wallet) do
    public = Wallet.pubkey_long!(wallet)

    if :erlang.system_info(:otp_release) |> List.to_integer() >= 28 do
      :public_key.der_encode(
        :SubjectPublicKeyInfo,
        {:SubjectPublicKeyInfo,
         {:SubjectPublicKeyInfo_algorithm, {1, 2, 840, 10_045, 2, 1},
          {:namedCurve, {1, 3, 132, 0, 10}}}, public}
      )
    else
      term =
        {:OTPSubjectPublicKeyInfo,
         {:PublicKeyAlgorithm, {1, 2, 840, 10_045, 2, 1}, {:namedCurve, {1, 3, 132, 0, 10}}},
         public}

      :public_key.pkix_encode(:OTPSubjectPublicKeyInfo, term, :otp)
    end
  end

  def wallet_private_pem(wallet) do
    privkey = Wallet.privkey!(wallet)
    pubkey = Wallet.pubkey_long!(wallet)

    der =
      :public_key.der_encode(
        :ECPrivateKey,
        {:ECPrivateKey, 1, privkey, {:namedCurve, {1, 3, 132, 0, 10}}, pubkey, :asn1_NOVALUE}
      )

    :public_key.pem_encode([{:ECPrivateKey, der, :not_encrypted}])
  end

  @doc """
  This function converts a PEM encoded binary representation of a Secp256k1 curve private key into a DiodeClient.Wallet.t().
  """
  def wallet_from_pem(pem) do
    [{:ECPrivateKey, der, _}] = :public_key.pem_decode(pem)

    {:ECPrivateKey, _version, privkey, {:namedCurve, {1, 3, 132, 0, 10}}, pubkey, :asn1_NOVALUE} =
      :public_key.der_decode(:ECPrivateKey, der)

    wallet = Wallet.from_privkey(privkey)
    ^pubkey = Wallet.pubkey_long!(wallet)
    wallet
  end

  defp cbor_bytes(data) do
    %CBOR.Tag{tag: :bytes, value: data}
  end

  @doc """
  This function decodes a textual representation of an ICP Principal identifier into a binary representation.

  # Example
  ```
  iex> ICPAgent.decode_textual("bkyz2-fmaaa-aaaaa-qaaaq-cai")
  <<128, 0, 0, 0, 0, 16, 0, 1, 1, 1>>
  ```
  """
  def decode_textual(canister_id) do
    <<_crc32::binary-size(4), canister_bin_id::binary>> =
      String.replace(canister_id, "-", "") |> Base.decode32!(case: :lower, padding: false)

    canister_bin_id
  end
end
