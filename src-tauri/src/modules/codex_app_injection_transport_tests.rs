use super::*;

#[tokio::test]
async fn renderer_sends_only_state_until_document_reloads() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        for (sequence, install, model) in [
            (0, false, None),
            (1, true, Some("first")),
            (2, false, Some("first")),
            (3, false, Some("changed")),
            (4, false, None),
            (5, true, Some("reloaded")),
        ] {
            let request = socket.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
            assert_eq!(request["method"], "Runtime.evaluate");
            let expression = request["params"]["expression"].as_str().unwrap();
            if install {
                assert!(expression.len() > 100_000);
                assert!(expression.contains("heavy_renderer_definition"));
                assert!(expression.contains("fixture-localized-label"));
            } else {
                assert!(expression.len() < 400);
                assert!(!expression.contains("fixture-localized-label"));
                if sequence == 2 {
                    assert!(expression.contains("(null,"));
                    assert!(!expression.contains("selectedModel"));
                }
            }
            let result = match model {
                Some(model) => json!({"selectedModel":model, "refreshRequestToken":"fixture"}),
                None => Value::Null,
            };
            assert_eq!(request["id"], 2, "{sequence}");
            socket
                .send(Message::Text(
                    json!({"id":request["id"], "result":{"result":{"value":result}}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
        }
    });
    let target = CdpTarget {
        target_type: "page".into(),
        target_id: "fixture".into(),
        url: "app://-/home".into(),
        websocket_url: Some(format!("ws://127.0.0.1:{port}/devtools/page/fixture")),
    };
    let mut transport = Transport::default();
    let definition = format!(
        "(state, labels) => {{ /* heavy_renderer_definition {} */ return state; }}",
        "x".repeat(100_000)
    );
    let labels = json!({"close":"fixture-localized-label"});
    for model in ["first", "first", "changed", "reloaded"] {
        let update = RendererUpdate {
            kind: QUOTA_SCRIPT_KIND,
            definition: &definition,
            configuration_key: "fixture",
            configuration: &labels,
            payload: Arc::new(json!({"selectedModel":model})),
            install_before_document: false,
        };
        let result = transport.update(&target, &update).await.unwrap();
        assert_eq!(result.selected_model.as_deref(), Some(model));
        assert_eq!(result.refresh_request_token.as_deref(), Some("fixture"));
    }
    server.await.unwrap();
    transport.reconcile(&[]);
    assert!(transport.connections.is_empty());
}
