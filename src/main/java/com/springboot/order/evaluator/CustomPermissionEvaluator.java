package com.springboot.order.evaluator;

import com.springboot.order.repository.OrderRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component("permissionEvaluator")
@RequiredArgsConstructor
public class CustomPermissionEvaluator {

    private final OrderRepository orderRepository;

    public boolean isOrderOwner(Long orderId, Authentication authentication) {
        Long memberId = (Long) authentication.getPrincipal();
        return orderRepository.findById(orderId)
                .map(order -> order.getMember().getMemberId().equals(memberId))
                .orElse(false);
    }
}
